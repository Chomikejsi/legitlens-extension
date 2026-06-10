import { runAnalyzers } from "../analyzers/index.js";
import { translateEvidencePl, translateFreeTextPl, translateTextPl, translateTitlePl } from "../core/plTranslations.js";
import { onlySignalGroups, scoreSignals } from "../core/scoring.js";
import { createSmartReview } from "../core/smartReview.js";
let GEMINI_API_KEY = "";

try {
  ({ GEMINI_API_KEY } = await import("../../config.local.js"));
} catch {
  // The local scanner remains fully available when optional AI config is absent.
}

const scanButton = document.querySelector("#scan-button");
const languageButtons = [...document.querySelectorAll("[data-lang]")];
const statusBox = document.querySelector("#status");
const resultBox = document.querySelector("#result");
const GEMINI_MODEL = "gemini-2.5-flash-lite";
const GEMINI_API_URL = `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`;
const GEMINI_CACHE_TTL = 30 * 60 * 1000;
let lastResult = null;
let activeScanId = 0;
let lang = localStorage.getItem("legitlens-lang") || "pl";

scanButton.addEventListener("click", scanCurrentTab);
applyLanguage();

languageButtons.forEach((button) => {
  button.addEventListener("click", () => {
    lang = button.dataset.lang;
    localStorage.setItem("legitlens-lang", lang);
    applyLanguage();
    if (lastResult) renderResult(lastResult);
  });
});

async function scanCurrentTab() {
  const scanId = ++activeScanId;
  setLoading(true);
  setStatus(ui("scanning"));
  resultBox.classList.add("is-hidden");

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) {
    renderError(ui("noTabTitle"), ui("noTabBody"));
    setStatus("", true);
    return;
  }

  if (!/^https?:\/\//i.test(tab.url || "")) {
    renderError(ui("blockedPageTitle"), ui("blockedPageBody"));
    setStatus("", true);
    return;
  }

  try {
    const [{ result: snapshot }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: collectPageSnapshot
    });

    if (!snapshot) throw new Error("Page snapshot is empty");
    const [domainIntel, linkedTrustPages] = await Promise.all([
      fetchDomainIntel(snapshot.hostname),
      fetchLinkedTrustPages(snapshot)
    ]);
    snapshot.domainIntel = domainIntel;
    snapshot.linkedTrustPages = linkedTrustPages;

    const analyzerResult = runAnalyzers(snapshot);
    const groupedSignals = onlySignalGroups(analyzerResult);
    const scoring = scoreSignals(groupedSignals, analyzerResult.pageType);
    const allSignals = Object.values(groupedSignals).flat();
    const visibleSignals = buildMinimalSignals(scoring.explainability.topRisks, scoring.explainability.topPositiveSignals);

    lastResult = {
      snapshot,
      pageType: analyzerResult.pageType,
      aiContext: analyzerResult.aiContext,
      securityContext: analyzerResult.securityContext,
      groupedSignals,
      allSignals,
      visibleSignals,
      signalsById: Object.fromEntries(allSignals.map((item) => [item.id, item])),
      scoring,
      geminiAnalysis: readGeminiCache(snapshot.url) || { status: "loading" }
    };

    renderResult(lastResult);
    setStatus("");
    setLoading(false);
    void runGeminiAnalysisInBackground(lastResult, scanId, tab.windowId);
  } catch (error) {
    renderError(ui("scanFailedTitle"), explainScanError(error));
    setStatus("", true);
  } finally {
    setLoading(false);
  }
}

function renderResult(result) {
  const { scoring, snapshot, securityContext } = result;
  const smartReview = createSmartReview(result, lang);
  const displayedContext = resolveDisplayedContext(result, smartReview);
  const finalScore = getDisplayedScore(result, smartReview);
  const finalStatus = statusFromScore(finalScore);
  const tone = scoreTone(finalScore);
  const visibleSignals = buildVisibleSignalsForUi(result, smartReview);

  resultBox.innerHTML = `
    <section class="score-card ${tone}">
      <div class="score-ring">
        <span>${finalScore}</span>
        <small>/100</small>
      </div>
      <div>
        <p class="eyebrow">${escapeHtml(snapshot.hostname)}</p>
        <p class="context">${escapeHtml(displayedContext.label)}</p>
        <h2>${escapeHtml(statusLabel(finalStatus))}</h2>
        <p>${escapeHtml(localizeFreeText(smartReview.summary))}</p>
        <small class="score-source">${escapeHtml(scoreSourceLabel(result.geminiAnalysis))}</small>
      </div>
    </section>

    ${renderGeminiAnalysis(result.geminiAnalysis)}

    <section class="safety-note">
      <span>${escapeHtml(ui("safetyNoteTitle"))}</span>
      <p>${escapeHtml(ui("safetyNoteBody"))}</p>
    </section>

    <section class="summary-card compact">
      <h3>${escapeHtml(ui("keyFindings"))}</h3>
      <div class="mini-list">
        ${
          visibleSignals.length
            ? visibleSignals.map(renderMiniSignal).join("")
            : `<p>${escapeHtml(ui("noMajorRisks"))}</p>`
        }
      </div>
      <div class="single-recommendation">
        <span>${escapeHtml(ui("recommendation"))}</span>
        <strong>${escapeHtml(localizeFreeText(smartReview.finalRecommendation))}</strong>
      </div>
    </section>

    <details class="summary-card compact details-card">
      <summary>${escapeHtml(ui("showDetails"))}</summary>
      <div class="details-body">
        <h3>${escapeHtml(ui("whyScore"))}</h3>
        <p class="reason-copy">${escapeHtml(scoreNarrative(finalScore, smartReview))}</p>
        <div class="domain-grid">
          <span>${escapeHtml(ui("domain"))}</span><strong>${escapeHtml(domainStatus(securityContext))}</strong>
          <span>HTTPS</span><strong>${escapeHtml(connectionStatus(scoring))}</strong>
          <span>${escapeHtml(ui("forms"))}</span><strong>${escapeHtml(formStatus(scoring))}</strong>
          <span>${escapeHtml(ui("links"))}</span><strong>${escapeHtml(linkStatus(scoring))}</strong>
          <span>${escapeHtml(ui("detectedContext"))}</span><strong>${escapeHtml(displayedContext.label)}</strong>
          <span>${escapeHtml(ui("confidence"))}</span><strong>${escapeHtml(`${Math.round(displayedContext.confidence * 100)}%`)}</strong>
        </div>
        ${renderLayerBars(scoring.layers)}
        ${renderDetailList(ui("manualChecks"), smartReview.manualChecks)}
      </div>
    </details>
  `;
  resultBox.classList.remove("is-hidden");
}

async function runGeminiAnalysisInBackground(result, scanId, windowId) {
  if (result.geminiAnalysis?.status === "success" && result.geminiAnalysis?.cached) return;

  try {
    const smartReview = createSmartReview(result, lang);
    const scanData = buildGeminiScanData(result, smartReview);
    const visualContext = shouldUseVisualAnalysis(result)
      ? await captureVisualContext(windowId)
      : null;
    const data = await analyzeWithGemini(scanData, visualContext);
    data.analysis_mode = visualContext ? "technical_and_visual" : "technical";
    if (scanId !== activeScanId || lastResult !== result) return;

    result.geminiAnalysis = {
      status: "success",
      data,
      adjustedScore: calculateGeminiAdjustedScore(smartReview.suggestedScore, data, result),
      cached: false
    };
    writeGeminiCache(result.snapshot.url, result.geminiAnalysis);
  } catch (error) {
    console.warn("Gemini analysis unavailable:", error);
    if (scanId !== activeScanId || lastResult !== result) return;
    result.geminiAnalysis = {
      status: "error",
      message: ui("aiUnavailable")
    };
  }

  renderResult(result);
}

function shouldUseVisualAnalysis(result) {
  if (result.pageType?.type !== "ecommerce" || hasHardSensitiveContext(result)) return false;
  if (/(?:\/|^)(?:account|konto|orders?|zamowienia|checkout|cart|koszyk|payment|platnosc|login|signin)(?:\/|$|\?)/i.test(result.snapshot.url || "")) {
    return false;
  }
  const sensitiveCategories = result.securityContext?.sensitiveCategories || [];
  if (sensitiveCategories.some((item) => ["banking", "payment", "login", "crypto", "health", "medical", "government"].includes(item))) {
    return false;
  }
  return buildCommerceIndicators(result).length >= 2;
}

async function captureVisualContext(windowId) {
  try {
    const dataUrl = await chrome.tabs.captureVisibleTab(windowId, {
      format: "jpeg",
      quality: 55
    });
    const match = /^data:(image\/jpeg);base64,(.+)$/i.exec(dataUrl || "");
    if (!match || match[2].length > 2_500_000) return null;
    return { mimeType: match[1], data: match[2] };
  } catch (error) {
    console.warn("Visual analysis unavailable:", error);
    return null;
  }
}

function getDisplayedScore(result, smartReview) {
  const adjustedScore = result.geminiAnalysis?.adjustedScore;
  return Number.isFinite(adjustedScore) ? adjustedScore : smartReview.suggestedScore;
}

function resolveDisplayedContext(result, smartReview) {
  const localContext = {
    label: smartReview.contextLabel,
    confidence: smartReview.contextConfidence
  };
  const analysis = result.geminiAnalysis;
  const aiContext = analysis?.status === "success" ? analysis.data?.page_context : "";
  const aiConfidence = Number(analysis?.data?.page_context_confidence) || 0;

  if (!aiContext || aiConfidence < 70) return localContext;
  if (aiContext === "generic" && smartReview.contextConfidence >= 0.7) return localContext;
  if (hasHardSensitiveContext(result) && !["banking", "payment", "login", "crypto"].includes(aiContext)) {
    return localContext;
  }

  return {
    label: aiPageContextLabel(aiContext),
    confidence: aiConfidence / 100
  };
}

function hasHardSensitiveContext(result) {
  const banking = result.securityContext?.bankingContext;
  if (banking?.isOfficialBankingDomain || banking?.possibleBankingImpersonation) return true;

  const sensitiveField = (result.snapshot.forms || []).some((form) => {
    const fields = (form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" ");
    return /\b(password|passwd|haslo|cvv|cvc|iban|blik|sms|otp|totp|card[-_ ]?number|numer[-_ ]?karty|seed|private[-_ ]?key|recovery[-_ ]?phrase)\b/i.test(fields);
  });
  if (sensitiveField) return true;

  return result.allSignals.some((item) => (
    (item.severity === "high" || item.severity === "critical") &&
    /banking-possible-impersonation|forms-login-on-impersonation|forms-password-http|forms-card|forms-code|forms-seed|polish-scam|typo-brand-impersonation/i.test(item.id)
  ));
}

function aiPageContextLabel(context) {
  const labels = {
    pl: {
      banking: "Bankowość lub finanse",
      payment: "Płatność",
      login: "Logowanie lub konto",
      marketplace: "Marketplace",
      courier: "Kurier / przesyłka",
      ecommerce: "Sklep lub produkt",
      saas: "Aplikacja internetowa",
      news: "Portal informacyjny",
      article: "Artykuł",
      blog: "Blog",
      wiki: "Encyklopedia / wiki",
      search_engine: "Wyszukiwarka",
      portfolio: "Portfolio",
      documentation: "Dokumentacja",
      streaming: "Streaming",
      forum: "Forum",
      gaming: "Gry",
      community: "Społeczność",
      business: "Strona firmowa",
      education: "Edukacja",
      government: "Strona urzędowa",
      healthcare: "Zdrowie",
      crypto: "Kryptowaluty",
      social_media: "Media społecznościowe",
      support: "Pomoc / wsparcie",
      downloads: "Pobieranie plików",
      productivity: "Narzędzie do pracy",
      entertainment: "Rozrywka",
      generic: "Zwykła strona"
    },
    en: {
      banking: "Banking or finance",
      payment: "Payment",
      login: "Login or account",
      marketplace: "Marketplace",
      courier: "Courier or parcel",
      ecommerce: "Shop or product",
      saas: "Web application",
      news: "News portal",
      article: "Article",
      blog: "Blog",
      wiki: "Encyclopedia / wiki",
      search_engine: "Search engine",
      portfolio: "Portfolio",
      documentation: "Documentation",
      streaming: "Streaming",
      forum: "Forum",
      gaming: "Gaming",
      community: "Community",
      business: "Business website",
      education: "Education",
      government: "Government website",
      healthcare: "Healthcare",
      crypto: "Cryptocurrency",
      social_media: "Social media",
      support: "Support / help",
      downloads: "Downloads",
      productivity: "Productivity tool",
      entertainment: "Entertainment",
      generic: "General website"
    }
  };
  return labels[lang]?.[context] || labels.en[context] || labels[lang].generic;
}

function statusFromScore(score) {
  if (score >= 81) return "Safe";
  if (score >= 61) return "Mostly safe";
  if (score >= 31) return "Suspicious";
  return "High risk";
}

function scoreSourceLabel(analysis) {
  if (analysis?.status === "success") {
    return analysis.cached ? ui("aiScoreCached") : ui("aiScoreIncluded");
  }
  if (analysis?.status === "loading") return ui("baseScoreAiPending");
  return ui("baseScoreOnly");
}

function calculateGeminiAdjustedScore(baseScore, analysis, result) {
  const strongLocalRisks = result.allSignals.filter((item) => (
    item.type === "danger" &&
    (item.severity === "high" || item.severity === "critical")
  )).length;
  const localPositiveCount = result.allSignals.filter((item) => item.type === "positive").length;
  const localDropshippingSignal = result.allSignals.some((item) => item.id === "ecommerce-possible-dropshipping");
  let adjustment = 0;

  if (analysis.risk_level === "low" && localPositiveCount > 0) adjustment = 3;
  if (analysis.risk_level === "medium") adjustment = strongLocalRisks ? -2 : 0;
  if (analysis.risk_level === "high") adjustment = strongLocalRisks ? -6 : -2;
  if (analysis.risk_level === "critical") adjustment = strongLocalRisks >= 2 ? -10 : -3;
  if (analysis.business_model === "possible_dropshipping" && localDropshippingSignal) {
    adjustment -= analysis.business_model_confidence >= 75 ? 4 : 2;
  }

  let adjustedScore = Math.max(0, Math.min(100, Math.round(baseScore + adjustment)));
  if (baseScore > 30 && strongLocalRisks < 2) adjustedScore = Math.max(31, adjustedScore);
  if (baseScore <= 30) adjustedScore = Math.min(30, adjustedScore);
  return adjustedScore;
}

function readGeminiCache(url) {
  try {
    const raw = localStorage.getItem(geminiCacheKey(url));
    if (!raw) return null;
    const cached = JSON.parse(raw);
    if (!cached?.savedAt || Date.now() - cached.savedAt > GEMINI_CACHE_TTL) {
      localStorage.removeItem(geminiCacheKey(url));
      return null;
    }
    return {
      status: "success",
      data: validateGeminiAnalysis(cached.data),
      adjustedScore: Number(cached.adjustedScore),
      cached: true
    };
  } catch {
    return null;
  }
}

function writeGeminiCache(url, analysis) {
  try {
    localStorage.setItem(geminiCacheKey(url), JSON.stringify({
      savedAt: Date.now(),
      data: analysis.data,
      adjustedScore: analysis.adjustedScore
    }));
  } catch {
    // Cache is optional; the scan remains fully functional without it.
  }
}

function geminiCacheKey(url) {
  let hash = 2166136261;
  for (const character of String(url || "")) {
    hash ^= character.charCodeAt(0);
    hash = Math.imul(hash, 16777619);
  }
  return `legitlens-gemini-v5-${(hash >>> 0).toString(16)}`;
}

function buildGeminiScanData(result, smartReview) {
  const riskSignals = Array.isArray(smartReview.importantRiskSignals) && smartReview.importantRiskSignals.length
    ? smartReview.importantRiskSignals
    : result.allSignals.filter((item) => item.type === "danger" || item.type === "warning");
  const positiveSignals = Array.isArray(smartReview.positiveSignals) && smartReview.positiveSignals.length
    ? smartReview.positiveSignals
    : result.allSignals.filter((item) => item.type === "positive");

  return {
    url: result.snapshot.url,
    domain: result.snapshot.hostname,
    https: result.snapshot.protocol === "https:",
    currentScore: smartReview.suggestedScore,
    detectedRisks: uniqueSignalTitles(riskSignals).slice(0, 12),
    positiveSignals: uniqueSignalTitles(positiveSignals).slice(0, 12),
    suspiciousKeywords: [
      ...detectSuspiciousKeywords(result.snapshot),
      ...buildPageContextIndicators(result),
      ...buildCommerceIndicators(result)
    ].slice(0, 24)
  };
}

function buildPageContextIndicators(result) {
  const indicators = [`lokalna klasyfikacja strony: ${result.pageType?.type || "generic"}`];
  const forms = result.snapshot.forms || [];
  const actions = normalizeGeminiKeywordText([
    ...(result.snapshot.buttons || []).map((item) => item.text),
    ...(result.snapshot.links || []).map((item) => item.text)
  ].join(" "));

  if (result.pageType?.type === "ecommerce" || /dodaj do koszyka|add to cart|produkt|cena|koszyk/.test(actions)) {
    indicators.push("widoczny katalog produktów lub koszyk");
  }
  if (forms.some((form) => (form.fields || []).some((field) => /password|passwd|haslo/i.test(`${field.type} ${field.name} ${field.label}`)))) {
    indicators.push("formularz zawiera pole hasła");
  }
  if (forms.some((form) => (form.fields || []).some((field) => /cvv|cvc|iban|blik|otp|card|numer.?karty/i.test(`${field.type} ${field.name} ${field.label}`)))) {
    indicators.push("formularz zawiera pola płatnicze lub jednorazowy kod");
  }
  if (result.securityContext?.bankingContext?.isOfficialBankingDomain) indicators.push("oficjalna domena bankowa lub płatnicza");
  if (result.securityContext?.bankingContext?.possibleBankingImpersonation) indicators.push("lokalny detektor podejrzewa podszywanie pod bank");
  return indicators;
}

function buildCommerceIndicators(result) {
  if (result.pageType?.type !== "ecommerce") return [];
  const indicators = [];
  const signalIds = new Set(result.allSignals.map((item) => item.id));
  const source = normalizeGeminiKeywordText([
    result.snapshot.title,
    result.snapshot.text,
    ...(result.snapshot.buttons || []).map((item) => item.text)
  ].join(" "));

  if (signalIds.has("ecommerce-possible-dropshipping")) indicators.push("lokalny detektor: możliwy model dropshippingowy");
  if (signalIds.has("ecommerce-extreme-discounts")) indicators.push("bardzo wysoki rabat lub przekreślona cena");
  if (signalIds.has("ecommerce-urgency-pressure")) indicators.push("presja czasu lub ograniczonej dostępności");
  if (signalIds.has("reviews-repeated-text") || signalIds.has("reviews-generic")) indicators.push("opinie mogą być powtarzalne lub mało konkretne");
  if (/(?:1|2|3|4)\s*[x×].{0,45}(?:-\s?\d{1,2}%|darmowa\s+wysylka)|rabat\s+ilosciowy/.test(source)) indicators.push("rabaty ilościowe typowe dla ofert jednoproduktowych");
  if (/(?:1|2|3|4)\s*(?:para|pary|par|sztuka|sztuki|sztuk|zestaw|zestawy).{0,80}(?:oszczedzasz|gratis|najpopularniejs|najbardziej\s+oplacal|oferta\s+specjalna)/.test(source)) {
    indicators.push("wielopak 1/2/3 sztuki lub pary z rosnącą obietnicą oszczędności");
  }
  if (/zostal(?:o|y|a)?\s+(?:tylko\s+)?\d+\s+(?:szt|sztuk|par|egzemplarzy)/.test(source)) indicators.push("komunikat o bardzo małej dostępności produktu");
  if (/polecane\s+przez\s+(?:ortoped|lekarz|specjalist)|natychmiastowa\s+ulga|lagodz(?:i|ace)\s+bol|redukcj[ae]\s+nacisku|korekcj[ae]\s+postawy/.test(source)) {
    indicators.push("mocne obietnice zdrowotne lub powołanie się na ekspertów");
  }
  if (/\d{3,}\+?\s+zadowolonych\s+klientow.{0,40}\d+\s+miesiecy/.test(source)) indicators.push("duża liczba klientów deklarowana w krótkim czasie");
  if (/(?:bonus|gratis).{0,35}(?:ebook|e-book|poradnik|kurs|prezent)/.test(source)) indicators.push("cyfrowy bonus dodany do oferty produktu");
  if (/(?:opinie|reviews?)\s*[:(]?\s*(?:[1-9]\d{3,}|[1-9]\d{2}\s?[+])/.test(source)) indicators.push("nietypowo duża liczba opinii przy niszowym produkcie");
  if (/czapk[ai].{0,40}(?:wentylator|solar|slonecz)|solar\s+fan\s+cap/.test(source)) indicators.push("generyczny gadżet często odsprzedawany na marketplace’ach");
  if (/(?:90|100|120)\s+dni.{0,40}(?:zwrot|gwarancj)|platn[aejy].{0,30}(?:gwarancj|ochron[ae])/.test(source)) indicators.push("rozszerzony zwrot lub płatna ochrona jako element sprzedażowy");
  if (/magazyn\s+w\s+ue|eu\s+warehouse|express\s+dostawa/.test(source)) indicators.push("deklarowany magazyn UE lub dostawa express");
  const offerProfile = result.snapshot.offerProfile || {};
  if (offerProfile.struckPrices?.length) indicators.push("widoczna cena przekreślona obok ceny promocyjnej");
  if (offerProfile.packageOptions?.length >= 2) indicators.push("kilka wariantów ilościowych tej samej oferty");
  if (offerProfile.countdownTexts?.length) indicators.push("widoczny licznik lub czasowe ograniczenie oferty");
  if (offerProfile.healthClaims?.length) indicators.push("widoczne obietnice zdrowotne lub eksperckie");
  return [...new Set(indicators)];
}

function uniqueSignalTitles(signals) {
  return [...new Set(signals.map((item) => translateSignal(item).title).filter(Boolean))];
}

function detectSuspiciousKeywords(snapshot) {
  const source = [
    snapshot.title,
    snapshot.text,
    ...(snapshot.buttons || []).map((item) => item.text),
    ...(snapshot.forms || []).flatMap((form) => [
      form.nearbyText,
      ...(form.fields || []).flatMap((field) => [field.type, field.name, field.label])
    ])
  ].join(" ");
  const normalized = normalizeGeminiKeywordText(source);
  const patterns = [
    ["BLIK", /\bblik\b/],
    ["CVV/CVC", /\b(?:cvv|cvc)\b/],
    ["kod SMS", /\b(?:kod\s+sms|sms\s+code)\b/],
    ["PESEL", /\bpesel\b/],
    ["hasło", /\b(?:haslo|password)\b/],
    ["dane karty", /\b(?:numer\s+karty|card\s+number)\b/],
    ["dopłata", /\b(?:doplac|doplata|doplaty)\b/],
    ["odbiór paczki", /\b(?:odbierz\s+paczke|paczka\s+czeka|parcel\s+is\s+waiting)\b/],
    ["blokada konta", /\b(?:konto\s+(?:zostanie\s+)?zablokowane|account\s+suspended)\b/],
    ["potwierdzenie płatności", /\b(?:potwierdz\s+platnosc|verify\s+payment)\b/],
    ["fraza odzyskiwania", /\b(?:seed\s+phrase|recovery\s+phrase|private\s+key)\b/],
    ["presja czasu", /\b(?:ostatnia\s+szansa|tylko\s+dzis|natychmiast|urgent|verify\s+now)\b/]
  ];

  return patterns.filter(([, pattern]) => pattern.test(normalized)).map(([label]) => label);
}

function normalizeGeminiKeywordText(value) {
  return String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

async function analyzeWithGemini(scanData, visualContext = null) {
  if (!GEMINI_API_KEY || GEMINI_API_KEY === "TU_WSTAW_SWÓJ_KLUCZ_API") {
    throw new Error("Gemini API key is not configured");
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), visualContext ? 12000 : 7000);
  const outputLanguage = lang === "pl" ? "Polish" : "English";
  const prompt = [
    "You are an additional website risk reviewer for LegitLens.",
    "Evaluate only the technical scan summary and, when provided, the current visible webpage screenshot. Do not change or recalculate the existing score.",
    "A keyword alone is not proof of fraud. Consider combinations of domain, HTTPS, risks and positive signals.",
    "Classify the actual page context separately. Do not classify an ordinary shop as banking merely because it mentions prices, bank transfer, payment on delivery, invoices, registration or customer accounts.",
    "Use banking, payment or login only when the page actually performs that sensitive flow or contains matching credential fields. Product catalogs and category pages should normally be ecommerce.",
    "Separately assess the likely business model. Standard retail usually has a broad, coherent catalog, ordinary per-item pricing and no concentrated direct-response funnel.",
    "Use possible_dropshipping for an offer that resembles white-label or direct-response resale even when the supplier is not visible. Require at least three aligned indicators such as an extreme crossed-out price, tiered 1/2/3-item bundles, artificial scarcity, a countdown, strong health claims, a digital bonus, unusually large social proof, generic supplier-style imagery or local-warehouse claims.",
    "If the local detector reports possible dropshipping and at least two other independent commerce indicators support it, do not dismiss it as standard retail unless the data contains strong contrary evidence.",
    "When a screenshot is attached, inspect visible package tiers, crossed-out prices, urgency banners, repeated stock photos, trust badges, health claims and the overall sales funnel. Visual appearance alone is never proof.",
    "Never call dropshipping a scam without separate fraud evidence. Use possible_dropshipping when several independent indicators align and explain which indicators caused that conclusion.",
    `Return concise user-facing text in ${outputLanguage}.`,
    `Every human-readable value in summary, red_flags, positive_signals, page_context_reason, business_model_reasons and recommendation MUST be written in ${outputLanguage}.`,
    "Technical scan data:",
    JSON.stringify(scanData)
  ].join("\n");
  const parts = [{ text: prompt }];
  if (visualContext?.data) {
    parts.push({
      inlineData: {
        mimeType: visualContext.mimeType,
        data: visualContext.data
      }
    });
  }

  try {
    const response = await fetch(GEMINI_API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": GEMINI_API_KEY
      },
      signal: controller.signal,
      body: JSON.stringify({
        contents: [{
          role: "user",
          parts
        }],
        generationConfig: {
          temperature: 0.15,
          responseMimeType: "application/json",
          responseSchema: {
            type: "OBJECT",
            properties: {
              risk_level: {
                type: "STRING",
                enum: ["low", "medium", "high", "critical"]
              },
              summary: { type: "STRING" },
              red_flags: {
                type: "ARRAY",
                items: { type: "STRING" }
              },
              positive_signals: {
                type: "ARRAY",
                items: { type: "STRING" }
              },
              page_context: {
                type: "STRING",
                enum: [
                  "banking", "payment", "login", "marketplace", "courier", "ecommerce", "saas",
                  "news", "article", "blog", "wiki", "search_engine", "portfolio", "documentation",
                  "streaming", "forum", "gaming", "community", "business", "education", "government",
                  "healthcare", "crypto", "social_media", "support", "downloads", "productivity",
                  "entertainment", "generic"
                ]
              },
              page_context_confidence: {
                type: "INTEGER",
                minimum: 0,
                maximum: 100
              },
              page_context_reason: { type: "STRING" },
              business_model: {
                type: "STRING",
                enum: ["standard_retail", "marketplace", "possible_dropshipping", "unclear"]
              },
              business_model_confidence: {
                type: "INTEGER",
                minimum: 0,
                maximum: 100
              },
              business_model_reasons: {
                type: "ARRAY",
                items: { type: "STRING" }
              },
              recommendation: { type: "STRING" }
            },
            required: [
              "risk_level",
              "summary",
              "red_flags",
              "positive_signals",
              "page_context",
              "page_context_confidence",
              "page_context_reason",
              "business_model",
              "business_model_confidence",
              "business_model_reasons",
              "recommendation"
            ]
          }
        }
      })
    });

    if (!response.ok) {
      throw new Error(`Gemini API returned ${response.status}`);
    }

    const payload = await response.json();
    const text = payload?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!text) throw new Error("Gemini response is empty");
    return reconcileGeminiBusinessModel(validateGeminiAnalysis(JSON.parse(text)), scanData);
  } finally {
    clearTimeout(timeoutId);
  }
}

function reconcileGeminiBusinessModel(analysis, scanData) {
  if (analysis.page_context !== "ecommerce" || analysis.business_model === "marketplace") return analysis;

  const source = normalizeGeminiKeywordText([
    ...(scanData.detectedRisks || []),
    ...(scanData.suspiciousKeywords || [])
  ].join(" "));
  const evidencePatterns = [
    /mozliwy model dropshippingowy|possible dropshipping/,
    /bardzo wysoki rabat|przekreslona cena|extreme discount/,
    /wielopak|wariantow ilosciowych|quantity discount|1\/2\/3/,
    /presja czasu|ograniczonej dostepnosci|licznik|countdown|mala dostepnosc/,
    /obietnice zdrowotne|eksperckie|health claim/,
    /cyfrowy bonus|ebook|e-book/,
    /duza liczba klientow|nietypowo duza liczba opinii|social proof/,
    /generyczny gadzet|supplier-style|magazyn ue|local warehouse/
  ];
  const evidenceCount = evidencePatterns.filter((pattern) => pattern.test(source)).length;
  const hasLocalDropshippingSignal = evidencePatterns[0].test(source);

  if (!hasLocalDropshippingSignal || evidenceCount < 3 || analysis.business_model === "possible_dropshipping") {
    return analysis;
  }

  const fallbackReasons = lang === "pl"
    ? [
        "Kilka niezależnych elementów oferty przypomina sprzedaż typu direct-response.",
        "Model sprzedaży warto potwierdzić, porównując produkt, zdjęcia i cenę w innych sklepach."
      ]
    : [
        "Several independent offer elements resemble a direct-response sales model.",
        "Confirm the sales model by comparing the product, images and price with other stores."
      ];

  return {
    ...analysis,
    business_model: "possible_dropshipping",
    business_model_confidence: Math.max(65, Math.min(85, analysis.business_model_confidence || 0)),
    business_model_reasons: fallbackReasons
  };
}

function validateGeminiAnalysis(value) {
  const allowedRiskLevels = new Set(["low", "medium", "high", "critical"]);
  const allowedBusinessModels = new Set(["standard_retail", "marketplace", "possible_dropshipping", "unclear"]);
  const allowedPageContexts = new Set([
    "banking", "payment", "login", "marketplace", "courier", "ecommerce", "saas",
    "news", "article", "blog", "wiki", "search_engine", "portfolio", "documentation",
    "streaming", "forum", "gaming", "community", "business", "education", "government",
    "healthcare", "crypto", "social_media", "support", "downloads", "productivity",
    "entertainment", "generic"
  ]);
  const riskLevel = allowedRiskLevels.has(value?.risk_level) ? value.risk_level : "medium";
  return {
    risk_level: riskLevel,
    summary: String(value?.summary || "").slice(0, 500),
    red_flags: normalizeGeminiList(value?.red_flags),
    positive_signals: normalizeGeminiList(value?.positive_signals),
    page_context: allowedPageContexts.has(value?.page_context) ? value.page_context : "generic",
    page_context_confidence: Math.max(0, Math.min(100, Math.round(Number(value?.page_context_confidence) || 0))),
    page_context_reason: String(value?.page_context_reason || "").slice(0, 300),
    business_model: allowedBusinessModels.has(value?.business_model) ? value.business_model : "unclear",
    business_model_confidence: Math.max(0, Math.min(100, Math.round(Number(value?.business_model_confidence) || 0))),
    business_model_reasons: normalizeGeminiList(value?.business_model_reasons),
    recommendation: String(value?.recommendation || "").slice(0, 500),
    analysis_mode: value?.analysis_mode === "technical_and_visual" ? "technical_and_visual" : "technical"
  };
}

function normalizeGeminiList(items) {
  if (!Array.isArray(items)) return [];
  return items.map((item) => String(item || "").trim()).filter(Boolean).slice(0, 3);
}

function renderGeminiAnalysis(analysis) {
  if (!analysis) return "";
  if (analysis.status === "loading") {
    return `
      <section class="summary-card compact ai-card">
        <div class="ai-head">
          <h3>${escapeHtml(ui("aiAnalysis"))}</h3>
          <span class="ai-pill loading">${escapeHtml(ui("aiLoadingBadge"))}</span>
        </div>
        <p>${escapeHtml(ui("aiLoadingBackground"))}</p>
      </section>
    `;
  }

  if (analysis.status !== "success") {
    return `
      <section class="summary-card compact ai-card">
        <div class="ai-head">
          <h3>${escapeHtml(ui("aiAnalysis"))}</h3>
          <span class="ai-pill off">${escapeHtml(ui("aiUnavailableBadge"))}</span>
        </div>
        <p>${escapeHtml(analysis.message || ui("aiUnavailable"))}</p>
      </section>
    `;
  }

  const data = analysis.data;
  return `
    <section class="summary-card compact ai-card">
      <div class="ai-head">
        <h3>${escapeHtml(ui("aiAnalysis"))}</h3>
        <span class="ai-pill ${escapeHtml(data.risk_level)}">${escapeHtml(aiRiskLabel(data.risk_level))}</span>
      </div>
      <div class="ai-analysis-mode">
        <span>${escapeHtml(data.analysis_mode === "technical_and_visual" ? ui("aiModeVisual") : ui("aiModeTechnical"))}</span>
      </div>
      <p class="ai-summary">${escapeHtml(data.summary)}</p>
      ${renderBusinessModel(data)}
      ${renderGeminiList(ui("aiRedFlags"), data.red_flags, "risk")}
      ${renderGeminiList(ui("aiPositiveSignals"), data.positive_signals, "positive")}
      <div class="ai-recommendation">
        <span>${escapeHtml(ui("recommendation"))}</span>
        <strong>${escapeHtml(data.recommendation)}</strong>
      </div>
    </section>
  `;
}

function renderBusinessModel(data) {
  if (!data?.business_model || data.business_model === "unclear") return "";
  return `
    <div class="ai-context-row business-model-row ${escapeHtml(data.business_model)}">
      <div>
        <span>${escapeHtml(ui("aiBusinessModel"))}</span>
        <strong>${escapeHtml(aiBusinessModelLabel(data.business_model))}</strong>
      </div>
      <div>
        <span>${escapeHtml(ui("confidence"))}</span>
        <strong>${escapeHtml(`${data.business_model_confidence}%`)}</strong>
      </div>
    </div>
    ${renderGeminiList(ui("aiBusinessModelReasons"), data.business_model_reasons, data.business_model === "possible_dropshipping" ? "risk" : "positive")}
  `;
}

function aiBusinessModelLabel(model) {
  const labels = {
    standard_retail: ui("aiModelRetail"),
    marketplace: ui("aiModelMarketplace"),
    possible_dropshipping: ui("aiModelDropshipping"),
    unclear: ui("aiModelUnclear")
  };
  return labels[model] || labels.unclear;
}

function renderGeminiList(title, items, tone) {
  if (!Array.isArray(items) || !items.length) return "";
  return `
    <div class="ai-list ${escapeHtml(tone)}">
      <span>${escapeHtml(title)}</span>
      ${items.map((item) => `<small>${escapeHtml(item)}</small>`).join("")}
    </div>
  `;
}

function aiRiskLabel(riskLevel) {
  const labels = {
    low: ui("aiRiskLow"),
    medium: ui("aiRiskMedium"),
    high: ui("aiRiskHigh"),
    critical: ui("aiRiskCritical")
  };
  return labels[riskLevel] || labels.medium;
}

function renderDetailList(title, items) {
  if (!Array.isArray(items) || !items.length) return "";
  return `
    <div class="detail-list">
      <span>${escapeHtml(title)}</span>
      ${items.slice(0, 3).map((item) => `<small>${escapeHtml(localizeFreeText(item))}</small>`).join("")}
    </div>
  `;
}

function scoreNarrative(finalScore, smartReview) {
  if (finalScore >= 81) return ui("whySafe");
  if (finalScore >= 61) return smartReview.scoreDrivers?.lowered?.length ? ui("whyMostlySafe") : ui("whyMostlySafeNoMajor");
  if (finalScore >= 31) return smartReview.scoreDrivers?.lowered?.length ? ui("whyCareful") : ui("whyCarefulNoMajor");
  return ui("whyRisky");
}

function scoreTone(score) {
  if (score <= 30) return "risky";
  if (score <= 60) return "careful";
  if (score <= 80) return "mostly-safe";
  return "safe";
}

function renderLayerBars(layers = {}) {
  const entries = [
    ["domainTrustScore", ui("layerDomain")],
    ["brandTrustScore", ui("layerBrand")],
    ["technicalTrustScore", ui("layerTechnical")],
    ["paymentTrustScore", ui("layerPayment")],
    ["reputationTrustScore", ui("layerReputation")],
    ["socialEngineeringTrustScore", ui("layerPressure")]
  ];
  return `
    <div class="layer-bars">
      ${entries.map(([key, label]) => {
        const value = Math.max(0, Math.min(100, Number(layers[key] || 0)));
        return `
          <div class="layer-row">
            <span>${escapeHtml(label)}</span>
            <div class="layer-track"><i style="width:${value}%"></i></div>
            <strong>${value}</strong>
          </div>
        `;
      }).join("")}
    </div>
  `;
}


function renderMiniSignal(item) {
  const translated = translateSignal(item);
  const recommendation = item.recommendation ? translateText(item.recommendation) : "";
  return `
    <article class="mini-signal ${escapeHtml(item.type)}">
      <span>${escapeHtml(translated.title)}</span>
      <small>${escapeHtml(translated.shortExplanation)}</small>
      ${recommendation ? `<em>${escapeHtml(recommendation)}</em>` : ""}
    </article>
  `;
}

function setStatus(message, isError = false) {
  statusBox.innerHTML = message ? `<span class="status-dot"></span><span>${escapeHtml(message)}</span>` : "";
  statusBox.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setLoading(isLoading) {
  scanButton.disabled = isLoading;
  scanButton.classList.toggle("is-loading", isLoading);
  document.body.classList.toggle("is-scanning", isLoading);
}

function renderError(title, message) {
  resultBox.innerHTML = `
    <section class="summary-card error-card">
      <h3>${escapeHtml(title)}</h3>
      <p>${escapeHtml(message)}</p>
      <button id="retry-button" class="ghost" type="button">${escapeHtml(ui("retry"))}</button>
    </section>
  `;
  resultBox.classList.remove("is-hidden");
  document.querySelector("#retry-button")?.addEventListener("click", scanCurrentTab);
}

function explainScanError(error) {
  const message = String(error?.message || "");
  if (/cannot access|extensions gallery|chrome:|edge:/i.test(message)) {
    return ui("blockedPageBody");
  }
  if (/receiving end|message port|could not establish/i.test(message)) {
    return ui("scriptRejected");
  }
  return message || ui("unusualPage");
}

function buildMinimalSignals(risks, positives) {
  const mainRisks = risks.slice(0, 3);
  if (mainRisks.length) return mainRisks;
  return positives.slice(0, 3);
}

function buildVisibleSignalsForUi(result, smartReview) {
  const risks = Array.isArray(smartReview.importantRiskSignals) ? smartReview.importantRiskSignals : [];
  const positives = Array.isArray(smartReview.positiveSignals) ? smartReview.positiveSignals : [];
  if (risks.length) return risks.slice(0, 3);
  if (positives.length) return positives.slice(0, 3);
  return buildMinimalSignals(result.scoring.explainability.topRisks, result.scoring.explainability.topPositiveSignals);
}

function domainStatus(securityContext) {
  if (securityContext?.bankingContext?.possibleBankingImpersonation) return ui("domainImpersonation");
  if (securityContext?.bankingContext?.isOfficialBankingDomain) return ui("officialBankDomain");
  if (securityContext?.platformContext?.officialPlatform) return `${ui("official")}: ${securityContext.platformContext.officialPlatform}`;
  return ui("unknownNeutral");
}

function connectionStatus(scoring) {
  const value = scoring.layers?.connectionSecurityScore ?? 0;
  if (value >= 90) return ui("safe");
  if (value >= 65) return ui("check");
  return ui("risky");
}

function formStatus(scoring) {
  const value = scoring.layers?.formRiskScore ?? 0;
  if (value >= 80) return ui("noFormRisk");
  if (value >= 65) return ui("warning");
  return ui("highRisk");
}

function linkStatus(scoring) {
  const value = scoring.layers?.linkRiskScore ?? 0;
  if (value >= 80) return ui("clean");
  if (value >= 65) return ui("checkLinks");
  return ui("risky");
}

async function fetchLinkedTrustPages(snapshot) {
  const candidates = selectTrustPageLinks(snapshot).slice(0, 6);
  if (!candidates.length) return [];

  const settled = await Promise.allSettled(candidates.map((link) => fetchTrustPage(link)));
  return settled
    .filter((result) => result.status === "fulfilled" && result.value?.text)
    .map((result) => result.value)
    .slice(0, 5);
}

function selectTrustPageLinks(snapshot) {
  const links = Array.isArray(snapshot.links) ? snapshot.links : [];
  const currentUrl = safeUrl(snapshot.url);
  if (!currentUrl) return [];

  const seen = new Set();
  return links
    .map((link) => ({ ...link, parsed: safeUrl(link.href) }))
    .filter((link) => {
      if (!link.parsed || !/^https?:$/.test(link.parsed.protocol)) return false;
      if (link.parsed.origin !== currentUrl.origin) return false;
      if (link.parsed.pathname === currentUrl.pathname && !link.parsed.search) return false;
      const normalized = `${link.parsed.origin}${link.parsed.pathname}${link.parsed.search}`;
      if (seen.has(normalized)) return false;
      seen.add(normalized);
      const label = `${link.text || ""} ${link.parsed.pathname} ${link.parsed.search}`.toLowerCase();
      if (/koszyk|cart|checkout|zamow|order|konto|account|login|logowanie|signin|sign-in/.test(label) && !/regulamin|terms|privacy|prywat|kontakt|contact|legal|firma/.test(label)) {
        return false;
      }
      return /kontakt|contact|pomoc|support|o-nas|o_nas|about|firma|company|regulamin|terms|warunki|privacy|prywatno|zwrot|return|refund|reklamac|dostaw|shipping|delivery|wysyl|wysył|impressum|legal|polic/i.test(label);
    })
    .sort((a, b) => trustLinkWeight(b) - trustLinkWeight(a));
}

function trustLinkWeight(link) {
  const label = `${link.text || ""} ${link.parsed?.pathname || ""}`.toLowerCase();
  let score = 0;
  if (/kontakt|contact|pomoc|support/.test(label)) score += 8;
  if (/regulamin|terms|warunki|legal|firma|company|impressum/.test(label)) score += 7;
  if (/privacy|prywatno/.test(label)) score += 6;
  if (/zwrot|return|refund|reklamac/.test(label)) score += 5;
  if (/dostaw|shipping|delivery|wysyl|wysył/.test(label)) score += 4;
  if (/footer|bottom/.test(link.selector || "")) score += 2;
  return score;
}

async function fetchTrustPage(link) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 1800);

  try {
    const response = await fetch(link.href, {
      signal: controller.signal,
      cache: "force-cache",
      credentials: "omit",
      redirect: "follow"
    });
    const contentType = response.headers.get("content-type") || "";
    if (!response.ok || !/text\/html|application\/xhtml\+xml/i.test(contentType)) return null;
    const html = await response.text();
    return parseTrustPage(html, response.url || link.href, link.text || "");
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

function parseTrustPage(html, url, sourceLinkText) {
  const doc = new DOMParser().parseFromString(html.slice(0, 350000), "text/html");
  doc.querySelectorAll("script, style, noscript, svg, canvas, template").forEach((node) => node.remove());
  const normalize = (value) => String(value || "").replace(/\s+/g, " ").trim();
  return {
    url,
    sourceLinkText: normalize(sourceLinkText).slice(0, 80),
    title: normalize(doc.title).slice(0, 120),
    text: normalize(doc.body?.textContent || "").slice(0, 30000),
    footerText: normalize(doc.querySelector("footer")?.textContent || "").slice(0, 5000)
  };
}

function safeUrl(value) {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

async function fetchDomainIntel(hostname) {
  const rootDomain = rootDomainForIntel(hostname);
  if (!rootDomain || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(rootDomain)) {
    return { checked: false, rootDomain, error: "Unsupported host" };
  }

  const cacheKey = `legitlens-domain-intel:${rootDomain}`;
  const cached = readDomainIntelCache(cacheKey);
  if (cached) return cached;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2400);

  try {
    const response = await fetch(`https://rdap.org/domain/${encodeURIComponent(rootDomain)}`, {
      signal: controller.signal,
      cache: "force-cache"
    });
    if (!response.ok) throw new Error(`RDAP ${response.status}`);
    const data = await response.json();
    const registeredAt = findRegistrationDate(data);
    const ageDays = registeredAt ? Math.max(0, Math.floor((Date.now() - new Date(registeredAt).getTime()) / 86400000)) : null;
    const registrantName = findRegistrantName(data);
    const registrar = findRegistrar(data);

    const intel = {
      checked: true,
      rootDomain,
      registeredAt,
      ageDays,
      registrantName,
      registrantHidden: !registrantName,
      registrar,
      source: "RDAP"
    };
    writeDomainIntelCache(cacheKey, intel);
    return intel;
  } catch (error) {
    return {
      checked: false,
      rootDomain,
      error: String(error?.name === "AbortError" ? "RDAP timeout" : error?.message || "RDAP unavailable")
    };
  } finally {
    clearTimeout(timeout);
  }
}

function readDomainIntelCache(cacheKey) {
  try {
    const cached = JSON.parse(localStorage.getItem(cacheKey) || "null");
    if (!cached?.savedAt || Date.now() - cached.savedAt > 86400000) return null;
    return cached.value || null;
  } catch {
    return null;
  }
}

function writeDomainIntelCache(cacheKey, value) {
  try {
    localStorage.setItem(cacheKey, JSON.stringify({ savedAt: Date.now(), value }));
  } catch {
    // Cache is only an optimization; scanning still works without it.
  }
}

function rootDomainForIntel(hostname = "") {
  const labels = String(hostname).toLowerCase().replace(/^www\./, "").split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  const secondLevel = labels.slice(-3).join(".");
  if (/\.(com|co|org|gov|net|edu)\.[a-z]{2}$/i.test(secondLevel)) return secondLevel;
  return labels.slice(-2).join(".");
}

function findRegistrationDate(data) {
  const events = Array.isArray(data?.events) ? data.events : [];
  return events.find((event) => /registration|created/i.test(event.eventAction || ""))?.eventDate ||
    events.find((event) => /last changed|last update/i.test(event.eventAction || ""))?.eventDate ||
    "";
}

function findRegistrantName(data) {
  const entities = Array.isArray(data?.entities) ? data.entities : [];
  const registrant = entities.find((entity) => (entity.roles || []).some((role) => /registrant|holder/i.test(role))) || entities[0];
  const vcard = Array.isArray(registrant?.vcardArray?.[1]) ? registrant.vcardArray[1] : [];
  const nameRow = vcard.find((row) => Array.isArray(row) && (row[0] === "fn" || row[0] === "org") && String(row[3] || "").trim());
  return String(nameRow?.[3] || "").trim().slice(0, 120);
}

function findRegistrar(data) {
  const entities = Array.isArray(data?.entities) ? data.entities : [];
  const registrar = entities.find((entity) => (entity.roles || []).some((role) => /registrar/i.test(role)));
  const vcard = Array.isArray(registrar?.vcardArray?.[1]) ? registrar.vcardArray[1] : [];
  const nameRow = vcard.find((row) => Array.isArray(row) && row[0] === "fn" && String(row[3] || "").trim());
  return String(nameRow?.[3] || "").trim().slice(0, 120);
}

function applyLanguage() {
  languageButtons.forEach((button) => {
    button.classList.toggle("is-active", button.dataset.lang === lang);
  });
  document.querySelectorAll("[data-i18n]").forEach((node) => {
    node.textContent = ui(node.dataset.i18n);
  });
}

function pageTypeLabel(pageType) {
  const labels = {
    checkout: { pl: "Płatność / checkout", en: "Checkout/payment page" },
    login: { pl: "Logowanie / konto", en: "Login/account page" },
    ecommerce: { pl: "Sklep / produkt", en: "E-commerce/product page" },
    app: { pl: "Aplikacja webowa", en: "Web app/workspace" },
    portfolio: { pl: "Portfolio osobiste", en: "Personal portfolio" },
    business: { pl: "Strona firmowa / usługi", en: "Business/service website" },
    content: { pl: "Treści / artykuły", en: "Content/blog page" },
    generic: { pl: "Strona ogólna", en: "General website" }
  };
  return labels[pageType?.type]?.[lang] || pageType?.label || labels.generic[lang];
}

function statusLabel(status) {
  const labels = {
    "Safe": { pl: "Bezpieczna", en: "Safe" },
    "Mostly safe": { pl: "Raczej bezpieczna", en: "Mostly safe" },
    "Suspicious": { pl: "Podejrzana", en: "Suspicious" },
    "Looks safe": { pl: "Wygląda bezpiecznie", en: "Looks safe" },
    "Be careful": { pl: "Zachowaj ostrożność", en: "Be careful" },
    "High risk": { pl: "Wysokie ryzyko", en: "High risk" }
  };
  return labels[status]?.[lang] || status;
}

const DOMAIN_INTEL_TITLE_TRANSLATIONS = {
  "Very fresh domain": "Bardzo swieza domena",
  "Fresh domain": "Swieza domena",
  "Established domain": "Domena istnieje od dawna",
  "Domain owner not visible in public data": "Wlasciciel domeny niewidoczny publicznie",
  "Domain owner visible": "Wlasciciel domeny widoczny",
  "Registrar information found": "Informacje o rejestratorze",
  "Domain age not checked": "Nie sprawdzono wieku domeny"
};

const DOMAIN_INTEL_TEXT_TRANSLATIONS = {
  "The domain appears to have been registered recently.": "Domena wyglada na zarejestrowana niedawno.",
  "The domain is relatively new, so it deserves a little more verification.": "Domena jest dość nowa, więc warto ją dodatkowo sprawdzić.",
  "The domain has existed for a longer time.": "Domena istnieje od dluzszego czasu.",
  "Public registration data does not clearly expose the domain owner.": "Publiczne dane rejestracyjne nie pokazuja jasno wlasciciela domeny.",
  "Public registration data exposes an organization or registrant name.": "Publiczne dane rejestracyjne pokazuja organizacje lub rejestrujacego.",
  "Domain registration data was not available in this local scan.": "Dane rejestracji domeny nie byly dostepne w tym skanie lokalnym."
};

function translateEvidence(value) {
  if (lang !== "pl") return String(value ?? "");
  return translateEvidencePl(value);
}

function localizeFreeText(value) {
  if (lang !== "pl") return String(value ?? "");
  return translateFreeTextPl(value);
}

function translateSignal(item) {
  if (lang !== "pl") {
    return {
      title: item.title,
      shortExplanation: item.shortExplanation
    };
  }
  return {
    title: translateTitle(item.title),
    shortExplanation: translateText(item.shortExplanation)
  };
}

function translateTitle(title) {
  const shared = translateTitlePl(title);
  if (shared !== String(title || "")) return shared;
  if (DOMAIN_INTEL_TITLE_TRANSLATIONS[title]) return DOMAIN_INTEL_TITLE_TRANSLATIONS[title];
  if (/ official domain$/.test(title)) return title.replace(" official domain", " - oficjalna domena");
  if (/ found$/.test(title)) return title.replace(" found", " wykryto");
  const map = {
    "Official domain detected": "Wykryto oficjalną domenę",
    "Possible fake banking domain": "Możliwa fałszywa domena bankowa",
    "Financial/login page is not on an official banking domain": "Finanse lub logowanie poza oficjalną domeną",
    "Financial page is not on an official banking domain": "Strona finansowa poza oficjalną domeną",
    "Bank name combined with login/security wording": "Nazwa banku połączona ze słowami logowania",
    "Bank-like domain uses suspicious TLD": "Bankopodobna domena używa podejrzanej końcówki",
    "Bank login form submits outside official domain": "Formularz bankowy wysyła dane poza oficjalną domenę",
    "Punycode domain detected": "Wykryto domenę punycode",
    "Suspicious TLD": "Podejrzana końcówka domeny",
    "Domain shape looks risky": "Adres domeny wygląda ryzykownie",
    "Known brand appears in unofficial domain": "Znana marka w nieoficjalnej domenie",
    "HTTPS connection": "Połączenie HTTPS",
    "Sensitive page uses HTTP": "Strona wrażliwa używa HTTP",
    "Page uses HTTP": "Strona używa HTTP",
    "Sensitive form submits over HTTP": "Formularz wrażliwy wysyła dane przez HTTP",
    "Sensitive link points to HTTP": "Link wrażliwy prowadzi do HTTP",
    "HTTP iframe detected": "Wykryto iframe HTTP",
    "Mixed content detected": "Wykryto mixed content",
    "Passive mixed content detected": "Wykryto pasywny mixed content",
    "Suspicious redirect parameter detected": "Podejrzany parametr przekierowania",
    "Shortened link used near login or payment": "Skrócony link przy logowaniu lub płatności",
    "Shortened links detected": "Wykryto skrócone linki",
    "Risky executable download link": "Ryzykowny plik do pobrania",
    "Redirect-style links detected": "Linki z przekierowaniami",
    "Link points to IP address": "Link prowadzi do adresu IP",
    "Checkout points to unfamiliar external domain": "Checkout prowadzi na nieznaną domenę",
    "Link text does not match destination": "Tekst linku nie zgadza się z celem",
    "YouTube page contains scam-like content": "YouTube zawiera treści podobne do scamu",
    "GitHub page links to downloadable artifacts": "GitHub prowadzi do plików do pobrania",
    "Marketplace payment may be moved outside platform": "Płatność może być przenoszona poza platformę",
    "Many popup/overlay-like elements": "Dużo popupów lub nakładek",
    "Many promotional banners": "Dużo banerów promocyjnych",
    "Legal links look visually hidden or tiny": "Linki prawne są mało widoczne",
    "Buttons point to external domains": "Przyciski prowadzą na zewnętrzne domeny",
    "Urgency UI elements detected": "Wykryto elementy pilności w UI",
    "Trust badge without proof": "Odznaka zaufania bez dowodu",
    "Page uses HTTPS": "Strona używa HTTPS",
    "Page does not use HTTPS": "Strona nie używa HTTPS",
    "Sensitive form is not safely submitted": "Formularz wrażliwy nie jest bezpiecznie wysyłany",
    "External iframes detected": "Wykryto zewnętrzne iframe",
    "Checkout may lead to another domain": "Checkout może prowadzić na inną domenę",
    "Domain shape looks unusual": "Domena wygląda nietypowo",
    "Domain may imitate a known brand": "Domena może podszywać się pod markę",
    "Unusually high external link ratio": "Nietypowo dużo linków zewnętrznych",
    "No obvious reviews/social proof section": "Brak oczywistej sekcji opinii",
    "Review/social proof section detected": "Wykryto sekcję opinii",
    "Repeated review-like text detected": "Powtarzające się opinie",
    "Reviews look generic": "Opinie wyglądają ogólnikowo",
    "Reviews have no visible dates": "Opinie nie mają widocznych dat",
    "Reviews lack identifiable authors": "Opinie nie mają rozpoznawalnych autorów",
    "Trusted-by section has no proof links": "Sekcja zaufania nie ma źródeł",
    "Analyzer skipped part of the page": "Analizator pominął część strony",
    "No forms detected": "Nie wykryto formularzy",
    "Login form detected": "Wykryto formularz logowania",
    "Payment-like fields detected": "Wykryto pola podobne do płatności",
    "Sensitive data fields detected": "Wykryto pola danych wrażliwych",
    "Form lacks nearby privacy explanation": "Formularz nie ma blisko informacji o prywatności",
    "Prices detected": "Wykryto ceny",
    "Product flow detected but price is unclear": "Wykryto zakup, ale cena jest niejasna",
    "Deal or discount wording detected": "Wykryto kontekst okazji lub promocji",
    "Extreme discount language detected": "Wykryto bardzo dużą promocję",
    "Urgency pressure detected": "Wykryto presję czasu",
    "Aggressive CTA detected": "Wykryto agresywne wezwanie do działania",
    "Product page has useful purchase information": "Strona produktu ma przydatne informacje",
    "Product information looks incomplete": "Informacje o produkcie są niepełne",
    "Risky payment wording detected": "Wykryto ryzykowny opis płatności",
    "Product page uses heavy hype": "Strona produktu używa mocnego hype’u",
    "Suspicious persuasion phrases detected": "Wykryto podejrzane zwroty perswazyjne",
    "Mixed languages detected": "Wykryto mieszanie języków",
    "Many exclamation marks": "Dużo wykrzykników",
    "Excessive uppercase wording": "Nadmierne użycie wielkich liter",
    "Many claims, little evidence": "Dużo obietnic, mało dowodów",
    "Very little content detected": "Wykryto mało treści",
    "Footer contains trust details": "Stopka zawiera dane zaufania",
    "Portfolio identity signals detected": "Wykryto sygnały tożsamości portfolio",
    "Email address is visible": "Adres e-mail jest widoczny",
    "No email address detected": "Brak widocznego adresu e-mail",
    "Phone number is visible": "Numer telefonu jest widoczny",
    "No phone number detected": "Brak widocznego numeru telefonu",
    "Physical address is visible": "Adres fizyczny jest widoczny",
    "No physical address detected": "Brak widocznego adresu firmy",
    "Company identifier detected": "Wykryto identyfikator firmy",
    "No NIP/VAT/REGON detected": "Brak NIP/VAT/REGON",
    "Footer has weak company details": "Stopka ma słabe dane firmy",
    "Wallet recovery phrase requested": "Strona prosi o frazę odzyskiwania portfela",
    "SMS/BLIK code requested on suspicious domain": "Kod SMS/BLIK na podejrzanej domenie",
    "Card data on unknown checkout": "Dane karty na nieznanym checkoutcie",
    "Password form is not protected by HTTPS": "Formularz hasła nie jest chroniony HTTPS",
    "Login form on possible impersonation domain": "Logowanie na domenie podszywającej się",
    "Personal-data form lacks visible privacy policy": "Formularz danych osobowych bez widocznej polityki prywatności",
    "Financial form lacks legal context": "Formularz finansowy bez kontekstu prawnego"
  };
  return map[title] || title;
}

function translateText(text) {
  if (lang !== "pl") return text;
  const shared = translateTextPl(text);
  if (shared !== String(text || "")) return shared;
  if (DOMAIN_INTEL_TEXT_TRANSLATIONS[text]) return DOMAIN_INTEL_TEXT_TRANSLATIONS[text];
  const map = {
    "The host exactly matches an official banking/payment domain.": "Host dokładnie pasuje do oficjalnej domeny banku lub płatności.",
    "The host is a subdomain of an official banking/payment domain.": "Host jest subdomeną oficjalnej domeny banku lub płatności.",
    "The domain contains the name of a known bank but is not listed as an official banking domain.": "Domena zawiera nazwę znanego banku, ale nie ma jej na liście oficjalnych domen.",
    "The page looks financial or login-related, but its domain is not in the official banking/payment allowlist.": "Strona wygląda na finansową lub logowania, ale domena nie jest na oficjalnej liście.",
    "The page looks financial or payment-related, but its domain is not in the official banking/payment allowlist.": "Strona wygląda na finansową lub płatniczą, ale domeny nie ma na oficjalnej liście banków i płatności.",
    "The domain combines a known financial brand with words often used in phishing domains.": "Domena łączy znaną markę finansową ze słowami często używanymi w phishingu.",
    "A bank-like domain uses a TLD often seen in low-trust campaigns.": "Bankopodobna domena używa końcówki często spotykanej w niskozaufanych kampaniach.",
    "A banking/login form sends data to a domain that does not match the official banking domain.": "Formularz bankowy lub logowania wysyła dane na domenę inną niż oficjalna.",
    "The domain uses IDN/punycode, which can be used for homograph attacks.": "Domena używa IDN/punycode, co może służyć do ataków z podobnymi znakami.",
    "This top-level domain is often seen in low-trust campaigns.": "Ta końcówka domeny często pojawia się w niskozaufanych kampaniach.",
    "The domain has many dots, hyphens, long labels or random-looking text.": "Domena ma dużo kropek, myślników, długie fragmenty albo losowo wyglądający tekst.",
    "The domain contains or resembles a known brand, but it is not an official domain for that brand.": "Domena zawiera lub przypomina znaną markę, ale nie jest jej oficjalną domeną.",
    "This page uses HTTPS, but HTTPS alone does not prove the site is legitimate.": "Strona używa HTTPS, ale sama kłódka nie oznacza, że strona jest prawdziwa.",
    "Connection is not secure for sensitive actions.": "Połączenie nie jest bezpieczne dla działań wrażliwych.",
    "The page is not loaded over an encrypted connection.": "Strona nie jest wczytana przez szyfrowane połączenie.",
    "A login, payment or personal-data form appears to submit without HTTPS.": "Formularz logowania, płatności lub danych osobowych może wysyłać dane bez HTTPS.",
    "A login or payment-like link leads to an unencrypted address.": "Link logowania lub płatności prowadzi do nieszyfrowanego adresu.",
    "The page embeds content over HTTP.": "Strona osadza treść przez HTTP.",
    "This HTTPS page loads scripts, styles, images or frames over HTTP.": "Strona HTTPS ładuje skrypty, style, obrazy lub ramki przez HTTP.",
    "This HTTPS page loads scripts, styles or frames over HTTP.": "Strona HTTPS ładuje skrypty, style lub ramki przez HTTP.",
    "This HTTPS page loads lower-risk assets, such as images, over HTTP.": "Strona HTTPS ładuje mniej ryzykowne zasoby, np. obrazy, przez HTTP.",
    "Redirect-style parameters were found on an official platform. This is usually normal, but final destinations still matter.": "Na oficjalnej platformie wykryto parametry przekierowań. Zwykle to normalne, ale cel linku nadal ma znaczenie.",
    "The URL or links contain redirect-like parameters used to send users elsewhere.": "Adres lub linki zawierają parametry przekierowania, które mogą przenosić użytkownika dalej.",
    "Shorteners hide the final destination.": "Skracacze ukrywają końcowy adres.",
    "The page links to a downloadable file type often used to distribute malware.": "Strona linkuje do typu pliku często używanego do dystrybucji złośliwego oprogramowania.",
    "Official platforms often use internal redirect parameters. This is noted but not treated as a major risk.": "Oficjalne platformy często używają wewnętrznych przekierowań. To informacja, nie duże ryzyko.",
    "Some links use parameters commonly seen in redirect chains.": "Niektóre linki używają parametrów typowych dla łańcuchów przekierowań.",
    "A link uses a raw IP address instead of a normal domain.": "Link używa adresu IP zamiast zwykłej domeny.",
    "A payment or checkout-like link leaves the current domain and does not match a known payment provider.": "Link płatności lub checkoutu opuszcza domenę i nie pasuje do znanego operatora płatności.",
    "A link displays one domain but points to another.": "Link pokazuje jedną domenę, ale prowadzi do innej.",
    "The current host matches an official platform allowlist entry.": "Aktualny host pasuje do oficjalnej listy platform.",
    "The official YouTube domain is trusted, but the page content mentions patterns common in giveaways or crypto scams.": "Domena YouTube jest oficjalna, ale treść zawiera wzorce typowe dla giveawayów lub scamów crypto.",
    "GitHub itself is official, but repository releases/downloads should be judged by project trust.": "GitHub jest oficjalny, ale release’y i pliki trzeba oceniać po zaufaniu do projektu.",
    "The page text suggests paying or contacting outside the marketplace.": "Tekst strony sugeruje płatność lub kontakt poza marketplace’em.",
    "Aggressive overlays can distract users and hide important details.": "Nachalne nakładki mogą rozpraszać i ukrywać ważne informacje.",
    "Heavy promotion density can be used to pressure quick purchases.": "Duża liczba promocji może wywierać presję szybkiego zakupu.",
    "Important policies should be easy to find.": "Ważne polityki powinny być łatwe do znalezienia.",
    "Some primary-looking buttons navigate away from this domain.": "Niektóre główne przyciski prowadzą poza tę domenę.",
    "Urgency text is visible in the interface.": "W interfejsie widać tekst pilności.",
    "A badge says trusted/verified/secure but does not link to evidence.": "Odznaka mówi trusted/verified/secure, ale nie prowadzi do dowodu.",
    "The current page is loaded over an encrypted connection.": "Strona jest wczytana przez szyfrowane połączenie.",
    "Sensitive data could be exposed or modified in transit.": "Dane wrażliwe mogą zostać przechwycone lub zmienione podczas przesyłania.",
    "A login, checkout or payment form appears to submit outside HTTPS.": "Formularz logowania, checkoutu lub płatności może wysyłać dane poza HTTPS.",
    "Parts of the page are embedded from other domains.": "Części strony są osadzone z innych domen.",
    "A payment or checkout-like link points away from the current domain.": "Link płatności lub checkoutu prowadzi poza aktualną domenę.",
    "The domain resembles a known brand but is not an exact match.": "Domena przypomina znaną markę, ale nie jest dokładnym dopasowaniem.",
    "A large share of links points to other domains.": "Duża część linków prowadzi do innych domen.",
    "No clear review or social proof section was detected.": "Nie wykryto jasnej sekcji opinii lub social proof.",
    "The page appears to contain reviews, testimonials or trust proof.": "Strona wydaje się zawierać opinie, testimonial lub dowody zaufania.",
    "Repeated testimonials can indicate copied or fake social proof.": "Powtarzalne opinie mogą oznaczać skopiowany lub sztuczny social proof.",
    "Several review-like texts are short and lack concrete details.": "Kilka opiniopodobnych tekstów jest krótkich i bez konkretów.",
    "Undated reviews are harder to verify.": "Opinie bez dat trudniej zweryfikować.",
    "Reviews without names or details carry less trust.": "Opinie bez nazwisk lub szczegółów mają mniejszą wartość.",
    "Logos or trust claims should link to real sources or case studies.": "Logotypy lub deklaracje zaufania powinny prowadzić do realnych źródeł albo case studies.",
    "This module hit an unusual page structure and skipped that part instead of failing the scan.": "Moduł trafił na nietypową strukturę strony i pominął tę część zamiast przerywać skan.",
    "No login, checkout or data collection forms were found on this page.": "Nie znaleziono formularzy logowania, checkoutu ani zbierania danych.",
    "A login form is present and appears to submit over HTTPS.": "Formularz logowania jest obecny i wygląda na wysyłany przez HTTPS.",
    "A login form may submit outside HTTPS.": "Formularz logowania może wysyłać dane poza HTTPS.",
    "The form appears to ask for card or payment data.": "Formularz wygląda, jakby prosił o dane karty lub płatności.",
    "The form appears to request sensitive personal identifiers or account data.": "Formularz może prosić o wrażliwe identyfikatory osobowe lub dane konta.",
    "A data collection form should link to privacy information near the submit action.": "Formularz zbierający dane powinien mieć informację o prywatności blisko przycisku wysyłki.",
    "Visible prices make the offer easier to verify.": "Widoczne ceny ułatwiają weryfikację oferty.",
    "A shop-like page should make price easy to verify.": "Strona sklepowa powinna jasno pokazywać cenę.",
    "Very large discounts can be legitimate, but they are common in deceptive shops.": "Bardzo duże rabaty mogą być prawdziwe, ale często pojawiają się w oszukańczych sklepach.",
    "Discount wording fits this content/deals context and is not treated as a shopping risk by itself.": "Słownictwo promocyjne pasuje do portalu z okazjami i samo w sobie nie jest ryzykiem zakupowym.",
    "The page uses urgency or scarcity language.": "Strona używa komunikatów pilności lub ograniczonej dostępności.",
    "High-pressure calls to action can push users into fast decisions.": "Nachalne wezwania do działania mogą popychać do szybkich decyzji.",
    "The page includes product detail, images and delivery-related information.": "Strona zawiera opis produktu, obrazy i informacje o dostawie.",
    "A purchase page should include description, photos, delivery and trust details.": "Strona zakupu powinna zawierać opis, zdjęcia, dostawę i dane zaufania.",
    "Direct transfer or unusual payment-only methods reduce buyer protection.": "Przelew bezpośredni lub nietypowe płatności zmniejszają ochronę kupującego.",
    "Lots of exclamation marks can signal pressure-focused selling.": "Dużo wykrzykników może oznaczać sprzedaż opartą na presji.",
    "The page uses phrases often seen in high-pressure or low-trust offers.": "Strona używa fraz typowych dla presji lub ofert niskiego zaufania.",
    "Heavy language mixing can indicate copied or automatically translated content.": "Silne mieszanie języków może oznaczać kopiowaną lub automatycznie tłumaczoną treść.",
    "Overly emotional copy can be used to push quick decisions.": "Zbyt emocjonalny tekst może wymuszać szybkie decyzje.",
    "Too much uppercase text can indicate aggressive marketing.": "Zbyt dużo wielkich liter może oznaczać agresywny marketing.",
    "The page makes broad claims but provides few concrete facts.": "Strona składa duże obietnice, ale daje mało konkretów.",
    "The page is short, so there is less visible context to verify.": "Strona jest krótka, więc jest mniej widocznego kontekstu do weryfikacji.",
    "A thin page gives little information to verify the offer or company.": "Krótka strona daje mało informacji do weryfikacji oferty lub firmy.",
    "The footer appears to contain legal or contact information.": "Stopka wygląda, jakby zawierała dane prawne lub kontaktowe.",
    "The page appears to include personal/portfolio identity signals.": "Strona zawiera sygnały tożsamości osoby lub portfolio.",
    "A visible email makes support and verification easier.": "Widoczny e-mail ułatwia kontakt i weryfikację.",
    "The page does not expose a clear email address.": "Strona nie pokazuje jasnego adresu e-mail.",
    "A visible phone number is a useful trust signal.": "Widoczny numer telefonu jest przydatnym sygnałem zaufania.",
    "The page does not expose a clear phone number.": "Strona nie pokazuje jasnego numeru telefonu.",
    "A physical address makes the company easier to verify.": "Adres fizyczny ułatwia weryfikację firmy.",
    "No obvious company address was found on the scanned page.": "Nie znaleziono oczywistego adresu firmy na skanowanej stronie.",
    "A tax/company identifier can help verify the business.": "Identyfikator podatkowy lub firmowy pomaga zweryfikować biznes.",
    "No clear company registration identifier was found.": "Nie znaleziono jasnego identyfikatora rejestracyjnego firmy.",
    "Legal/contact information is not obvious in the footer.": "Dane prawne lub kontaktowe nie są oczywiste w stopce.",
    "The form appears to request a seed phrase, private key or wallet recovery data.": "Formularz wygląda, jakby prosił o seed phrase, klucz prywatny lub dane odzyskiwania portfela.",
    "The page asks for a one-time code while the domain looks suspicious.": "Strona prosi o kod jednorazowy, a domena wygląda podejrzanie.",
    "The form appears to request card data outside a known checkout provider.": "Formularz prosi o dane karty poza znanym operatorem checkoutu.",
    "A password form appears to submit over an insecure connection.": "Formularz hasła może wysyłać dane przez niezabezpieczone połączenie.",
    "A login form appears on a domain that may imitate a trusted brand.": "Formularz logowania jest na domenie, która może podszywać się pod zaufaną markę.",
    "The form collects personal data, but no visible privacy policy was detected.": "Formularz zbiera dane osobowe, ale nie wykryto widocznej polityki prywatności.",
    "A financial-looking form appears without clear legal/company information nearby.": "Formularz finansowy pojawia się bez jasnych danych prawnych lub firmowych w pobliżu.",
    "Be very careful before logging in or paying on this domain.": "Zachowaj dużą ostrożność przed logowaniem lub płatnością na tej domenie.",
    "Treat this as a risk amplifier, especially near login or payment flows.": "Traktuj to jako czynnik zwiększający ryzyko, szczególnie przy logowaniu lub płatności.",
    "Verify the domain manually before sharing data.": "Ręcznie sprawdź domenę przed podaniem danych.",
    "Do not log in through this address. Open the service from a bookmark or by typing the official domain.": "Nie loguj się przez ten adres. Otwórz usługę z zakładki albo wpisz oficjalną domenę.",
    "Still verify the domain, forms and payment destination.": "Nadal sprawdź domenę, formularze i cel płatności.",
    "Do not enter any sensitive data on this page.": "Nie wpisuj na tej stronie żadnych danych wrażliwych.",
    "Avoid submitting personal data unless the page uses HTTPS.": "Nie wysyłaj danych osobowych, jeśli strona nie używa HTTPS.",
    "Do not submit this form.": "Nie wysyłaj tego formularza.",
    "Do not use this link for login or payment.": "Nie używaj tego linku do logowania ani płatności.",
    "Avoid interacting with embedded login or payment frames.": "Unikaj interakcji z osadzonymi ramkami logowania lub płatności.",
    "Do not trust sensitive actions until insecure resources are removed.": "Nie ufaj działaniom wrażliwym, dopóki niezabezpieczone zasoby nie zostaną usunięte.",
    "This is worth fixing by the site owner, but it is not a strong fraud signal by itself.": "Właściciel strony powinien to poprawić, ale samo w sobie nie jest to mocny sygnał oszustwa.",
    "Be cautious with external destinations, but this signal alone is not a major risk here.": "Uważaj na zewnętrzne cele, ale sam ten sygnał nie jest tutaj dużym ryzykiem.",
    "Still evaluate user-generated links, downloads and checkout links separately.": "Nadal oceniaj osobno linki użytkowników, pobrania i checkouty.",
    "Do not trust external links or wallet/payment instructions from the description/comments.": "Nie ufaj zewnętrznym linkom ani instrukcjom portfela/płatności z opisu lub komentarzy.",
    "Verify repository owner, stars, release history and checksums before running downloads.": "Sprawdź właściciela repozytorium, historię wydań i sumy kontrolne przed uruchomieniem plików.",
    "Keep payment and messages inside the marketplace.": "Zostaw płatność i wiadomości wewnątrz marketplace’u.",
    "Do not use shortened links for login or payment.": "Nie używaj skróconych linków do logowania ani płatności.",
    "Expand and verify shortened links before clicking.": "Rozwiń i sprawdź skrócony link przed kliknięciem.",
    "Download only from official vendors and verify release authors.": "Pobieraj tylko od oficjalnych dostawców i sprawdzaj autorów wydań.",
    "Only worry if the redirect sends you to an unfamiliar external domain.": "Martw się głównie wtedy, gdy przekierowanie prowadzi na nieznaną zewnętrzną domenę.",
    "Avoid login, payment or download actions through raw IP links.": "Unikaj logowania, płatności i pobierania przez linki z surowym adresem IP.",
    "Verify the destination domain before paying.": "Sprawdź domenę docelową przed płatnością.",
    "Hover or copy links before trusting displayed text.": "Najedź lub skopiuj link, zanim zaufasz wyświetlonemu tekstowi.",
    "Still verify HTTPS and avoid clicking login links from messages.": "Nadal sprawdź HTTPS i unikaj klikania linków logowania z wiadomości.",
    "Do not enter credentials or payment details unless you opened the service manually and verified the address.": "Nie wpisuj danych logowania ani płatności, jeśli nie otworzyłeś usługi ręcznie i nie sprawdziłeś adresu.",
    "Do not enter payment, banking or one-time code details unless you opened the service manually and verified the address.": "Nie wpisuj danych płatności, bankowości ani kodów jednorazowych, jeśli nie otworzyłeś usługi ręcznie i nie sprawdziłeś adresu.",
    "Open the bank by typing its official address manually.": "Otwórz bank, wpisując jego oficjalny adres ręcznie.",
    "Do not use this domain for banking or payment actions.": "Nie używaj tej domeny do bankowości ani płatności.",
    "Still verify that the details are complete and consistent.": "Nadal sprawdź, czy dane są kompletne i spójne.",
    "For a portfolio, verify external profile links rather than company registration data.": "Dla portfolio sprawdzaj raczej linki do profili niż dane rejestrowe firmy.",
    "Open it and check whether it contains real, complete information.": "Otwórz to i sprawdź, czy zawiera prawdziwe, kompletne informacje.",
    "Check whether this detail matches the legal identity of the business.": "Sprawdź, czy ta informacja pasuje do prawnej tożsamości firmy.",
    "Verify claims using sources outside this website.": "Zweryfikuj twierdzenia w źródłach poza tą stroną.",
    "Check whether the company details and policies are written consistently.": "Sprawdź, czy dane firmy i polityki są napisane spójnie.",
    "Look for factual proof, not only excitement.": "Szukaj faktów, nie tylko emocjonalnych haseł.",
    "Do not let urgency copy replace verification.": "Nie pozwól, żeby presja czasu zastąpiła weryfikację.",
    "Look for independent proof: reviews, company data, certificates or real examples.": "Szukaj niezależnych dowodów: opinii, danych firmy, certyfikatów lub realnych przykładów.",
    "Check external links or profile references if you need more context.": "Sprawdź zewnętrzne linki lub profile, jeśli potrzebujesz więcej kontekstu.",
    "Be careful if a purchase or login is requested without clear context.": "Uważaj, jeśli zakup lub logowanie pojawia się bez jasnego kontekstu.",
    "Risk from forms is low on this page, but links may still lead to forms elsewhere.": "Ryzyko formularzy na tej stronie jest niskie, ale linki mogą prowadzić do formularzy gdzie indziej.",
    "Verify the domain before entering a password.": "Sprawdź domenę przed wpisaniem hasła.",
    "Do not enter a password here.": "Nie wpisuj tutaj hasła.",
    "Only enter payment data on trusted checkout providers and verified domains.": "Wpisuj dane płatności tylko u zaufanych operatorów checkoutu i na zweryfikowanych domenach.",
    "Question why this data is needed and verify privacy/legal information first.": "Zastanów się, po co te dane są potrzebne, i najpierw sprawdź informacje o prywatności oraz dane prawne.",
    "Before submitting, find how your data will be used.": "Przed wysłaniem sprawdź, jak Twoje dane będą używane.",
    "Compare total price, delivery and return conditions before buying.": "Porównaj cenę całkowitą, dostawę i warunki zwrotu przed zakupem.",
    "Do not proceed until the final price and delivery costs are clear.": "Nie idź dalej, dopóki cena końcowa i koszty dostawy nie są jasne.",
    "Review the offer calmly and check return/payment terms first.": "Spokojnie przejrzyj ofertę i najpierw sprawdź zwroty oraz płatność.",
    "Still check seller identity and return rules before paying.": "Nadal sprawdź sprzedawcę i zasady zwrotu przed płatnością.",
    "Avoid buying until you can verify product details, delivery and seller policies.": "Unikaj zakupu, dopóki nie zweryfikujesz produktu, dostawy i zasad sprzedawcy.",
    "Prefer trusted payment processors with buyer protection.": "Wybieraj zaufanych operatorów płatności z ochroną kupującego.",
    "Treat emotional selling as a reason to verify facts more carefully.": "Traktuj emocjonalną sprzedaż jako powód do dokładniejszej weryfikacji.",
    "Scan result is still useful, but manually verify this area of the page.": "Wynik skanu nadal jest użyteczny, ale ręcznie sprawdź ten obszar strony.",
    "For unknown stores, look for independent reviews outside the website.": "Dla nieznanych sklepów szukaj niezależnych opinii poza stroną.",
    "Check whether the reviews contain dates, details and believable variety.": "Sprawdź, czy opinie mają daty, szczegóły i wiarygodną różnorodność.",
    "Look for reviews with dates, product details and verifiable authors.": "Szukaj opinii z datami, szczegółami produktu i możliwymi do sprawdzenia autorami.",
    "Give more trust to dated, specific and externally verifiable reviews.": "Bardziej ufaj opiniom z datą, konkretami i zewnętrzną weryfikacją.",
    "Do not rely only on anonymous testimonials.": "Nie opieraj się wyłącznie na anonimowych opiniach.",
    "Verify whether the claimed customers or partners are real.": "Sprawdź, czy wskazani klienci lub partnerzy są prawdziwi.",
    "Still verify company and payment details before trusting the site.": "Nadal sprawdź dane firmy i płatności przed zaufaniem stronie.",
    "Do not log in or pay on this page.": "Nie loguj się ani nie płać na tej stronie.",
    "Do not submit passwords, card data or personal identifiers here.": "Nie wysyłaj tutaj haseł, danych karty ani identyfikatorów osobowych.",
    "Check whether embedded checkout, payment or login frames belong to trusted providers.": "Sprawdź, czy osadzone ramki checkoutu, płatności lub logowania należą do zaufanych dostawców.",
    "Before paying, verify that the destination domain is an official payment provider.": "Przed płatnością sprawdź, czy domena docelowa należy do oficjalnego operatora płatności.",
    "Avoid shortened links on checkout, login and support flows.": "Unikaj skróconych linków przy checkoutcie, logowaniu i obsłudze klienta.",
    "Compare the domain carefully with the brand name and avoid logging in if it imitates a known brand.": "Porównaj domenę z marką i nie loguj się, jeśli domena ją imituje.",
    "Do not sign in through this page until the domain is independently verified.": "Nie loguj się przez tę stronę, dopóki domena nie zostanie niezależnie zweryfikowana.",
    "Verify external destinations before clicking payment, login or download links.": "Sprawdź zewnętrzne cele przed kliknięciem linków płatności, logowania lub pobierania.",
    "Close overlays and verify legal/contact information manually.": "Zamknij nakładki i ręcznie sprawdź dane prawne oraz kontaktowe.",
    "Do not rely on promotion banners; verify seller and policy details first.": "Nie opieraj się na banerach promocyjnych; najpierw sprawdź sprzedawcę i regulaminy.",
    "Open the policy pages and verify they are complete.": "Otwórz strony z politykami i sprawdź, czy są kompletne.",
    "Check external destinations before logging in or paying.": "Sprawdź zewnętrzne adresy przed logowaniem lub płatnością.",
    "Treat urgency as a reason to verify, not rush.": "Traktuj pilność jako powód do weryfikacji, nie pośpiechu.",
    "Do not trust badges unless they link to real verification.": "Nie ufaj odznakom, jeśli nie prowadzą do realnej weryfikacji.",
    "Slow down and verify the seller before reacting to time pressure.": "Zatrzymaj się i sprawdź sprzedawcę, zanim zareagujesz na presję czasu.",
    "Check the final destination before entering credentials.": "Sprawdź końcowy adres, zanim wpiszesz dane logowania.",
    "No major visible risk stands out, but still verify the site before sharing sensitive data.": "Nie widać mocnego alarmu, ale sprawdź stronę przed podaniem danych wrażliwych.",
    "Search for reviews outside the site before trusting these testimonials.": "Sprawdź opinie poza tą stroną, zanim im zaufasz.",
    "Verify price history, seller identity and return policy before buying.": "Sprawdź historię ceny, sprzedawcę i zasady zwrotu przed zakupem.",
    "If you leave this portal to buy something, verify the destination store separately.": "Jeśli przechodzisz z tego portalu do zakupu, sprawdź osobno sklep docelowy."
  };
  return map[text] || text;
}

function ui(key) {
  const messages = {
    title: { pl: "Skan zaufania", en: "Trust scan" },
    scan: { pl: "Skanuj", en: "Scan" },
    intro: { pl: "Otwórz stronę i kliknij Skanuj.", en: "Open any website and click Scan." },
    scanning: { pl: "Skanuję stronę...", en: "Scanning page..." },
    aiAnalysis: { pl: "Analiza AI", en: "AI analysis" },
    aiLoadingBadge: { pl: "Analiza", en: "Analyzing" },
    aiLoading: { pl: "Gemini analizuje techniczne podsumowanie i bezpieczny kontekst strony.", en: "Gemini is analyzing the technical summary and safe page context." },
    aiLoadingBackground: { pl: "Pełne podsumowanie jest już gotowe. AI dobiera dokładność analizy w tle.", en: "The full summary is ready. AI is selecting the appropriate analysis depth in the background." },
    aiUnavailableBadge: { pl: "Niedostępna", en: "Unavailable" },
    aiUnavailable: { pl: "Analiza AI chwilowo niedostępna. Wynik podstawowy nadal działa.", en: "AI analysis is temporarily unavailable. The basic result still works." },
    baseScoreAiPending: { pl: "Wynik lokalny gotowy · AI analizuje w tle", en: "Local score ready · AI is analyzing in the background" },
    baseScoreOnly: { pl: "Wynik lokalny", en: "Local score" },
    aiScoreIncluded: { pl: "Wynik wsparty analizą AI", en: "Score supported by AI analysis" },
    aiScoreCached: { pl: "Wynik wsparty AI · zapisany dla tego adresu", en: "AI-supported score · cached for this address" },
    aiBusinessModel: { pl: "Model sprzedaży", en: "Sales model" },
    aiBusinessModelReasons: { pl: "Dlaczego tak oceniono model", en: "Why this model was detected" },
    aiModeTechnical: { pl: "Analiza kodu i sygnałów strony", en: "Code and page-signal analysis" },
    aiModeVisual: { pl: "Analiza kodu, sygnałów i widoku strony", en: "Code, signals and visual analysis" },
    aiModelRetail: { pl: "Standardowa sprzedaż", en: "Standard retail" },
    aiModelMarketplace: { pl: "Marketplace", en: "Marketplace" },
    aiModelDropshipping: { pl: "Możliwy dropshipping", en: "Possible dropshipping" },
    aiModelUnclear: { pl: "Niejasny", en: "Unclear" },
    aiRedFlags: { pl: "Sygnały ostrzegawcze", en: "Red flags" },
    aiPositiveSignals: { pl: "Pozytywne sygnały", en: "Positive signals" },
    aiRiskLow: { pl: "Niskie ryzyko", en: "Low risk" },
    aiRiskMedium: { pl: "Średnie ryzyko", en: "Medium risk" },
    aiRiskHigh: { pl: "Wysokie ryzyko", en: "High risk" },
    aiRiskCritical: { pl: "Krytyczne", en: "Critical" },
    safetyNoteTitle: { pl: "Pamiętaj", en: "Remember" },
    safetyNoteBody: { pl: "Nawet wysoki wynik nie jest gwarancją. Nie działaj pod presją: sprawdź domenę, sprzedawcę i płatność poza tą stroną.", en: "Even a high score is not a guarantee. Do not act under pressure: verify the domain, seller and payment outside this page." },
    copied: { pl: "Skopiowano", en: "Copied" },
    copyReport: { pl: "Kopiuj raport", en: "Copy report" },
    highlight: { pl: "Podświetl", en: "Highlight" },
    retry: { pl: "Spróbuj ponownie", en: "Retry" },
    noTabTitle: { pl: "Nie widzę aktywnej karty.", en: "No active tab found." },
    noTabBody: { pl: "Otwórz zwykłą stronę www i spróbuj ponownie.", en: "Open a normal website and try again." },
    blockedPageTitle: { pl: "Tej strony nie da się przeskanować.", en: "This page cannot be scanned." },
    blockedPageBody: { pl: "Chrome blokuje skanowanie kart typu chrome://, edge://, rozszerzeń i plików systemowych.", en: "Chrome blocks scanning chrome://, edge://, extension and system file pages." },
    scanFailedTitle: { pl: "Nie udało się przeskanować tej strony.", en: "This page could not be scanned." },
    scriptRejected: { pl: "Strona nie przyjęła skryptu rozszerzenia. Odśwież stronę i kliknij skan jeszcze raz.", en: "The page rejected the extension script. Refresh the page and scan again." },
    unusualPage: { pl: "Strona ma nietypową strukturę albo blokuje wykonanie skryptu.", en: "The page has an unusual structure or blocks script execution." },
    domainConnection: { pl: "Domena i połączenie", en: "Domain & connection" },
    domain: { pl: "Domena", en: "Domain" },
    forms: { pl: "Formularze", en: "Forms" },
    links: { pl: "Linki", en: "Links" },
    keyFindings: { pl: "Najwazniejsze", en: "Key findings" },
    recommendation: { pl: "Co zrobić", en: "Recommendation" },
    showDetails: { pl: "Pokaż szczegóły", en: "Show details" },
    manualChecks: { pl: "Sprawdź ręcznie", en: "Manual checks" },
    whyScore: { pl: "Dlaczego taki wynik?", en: "Why this score?" },
    raisedScore: { pl: "Podnosi wynik", en: "Raises the score" },
    loweredScore: { pl: "Obniża wynik", en: "Lowers the score" },
    whySafe: { pl: "Wynik jest wysoki, bo nie widać mocnych alarmów, a kluczowe warstwy wyglądają poprawnie.", en: "The score is high because no strong alarms stand out and the key layers look healthy." },
    whyMostlySafe: { pl: "Wynik jest raczej dobry, ale kilka drobnych sygnałów nadal warto sprawdzić.", en: "The score is mostly good, but a few small signals are still worth checking." },
    whyMostlySafeNoMajor: { pl: "Nie widać krytycznych alarmów; wynik zostaje ostrożny, bo kontekst nie daje pełnej pewności.", en: "No critical alarms stand out; the score stays cautious because context is not fully certain." },
    whyCareful: { pl: "Wynik jest pośredni, bo strona wygląda używalnie, ale kilka sygnałów wymaga sprawdzenia.", en: "The score is in the middle because the page looks usable, but a few signals need verification." },
    whyCarefulNoMajor: { pl: "Wynik jest pośredni głównie przez brak pełnych danych lub neutralny kontekst, nie przez twardy dowód oszustwa.", en: "The score is in the middle mostly because of limited data or neutral context, not hard fraud evidence." },
    whyRisky: { pl: "Wynik jest niski, bo wykryto sygnały, które mogą narazić logowanie, płatność albo zaufanie do domeny.", en: "The score is low because signals may affect login, payment, or trust in the domain." },
    alertRed: { pl: "Czerwony alert", en: "Red alert" },
    alertYellow: { pl: "Żółty alert", en: "Yellow alert" },
    alertMostlySafe: { pl: "Raczej bezpieczne", en: "Mostly safe" },
    alertGreen: { pl: "Zielony status", en: "Green status" },
    alertRedBody: { pl: "Nie wpisuj danych i nie płać, dopóki nie zweryfikujesz domeny poza tą stroną.", en: "Do not enter data or pay until you verify the domain outside this page." },
    alertYellowBody: { pl: "Strona może być prawdziwa, ale wymaga ręcznego sprawdzenia najważniejszych punktów.", en: "The page may be legitimate, but the key checks need manual verification." },
    alertYellowBodyNoMajor: { pl: "Brakuje pełnej pewności, ale nie ma twardego dowodu scamu.", en: "There is not full certainty, but no hard scam proof is visible." },
    alertMostlySafeBody: { pl: "Brak krytycznych alarmów. Nadal uważaj na formularze, linki i płatności.", en: "No critical alarms. Still watch forms, links and payments." },
    alertGreenBody: { pl: "Nie wykryto mocnych zagrożeń w widocznym kontekście strony.", en: "No strong threats were found in the visible page context." },
    noStrongPositive: { pl: "Brak mocnego pozytywnego sygnału w tej warstwie.", en: "No strong positive signal in this layer." },
    noStrongRisk: { pl: "Brak mocnego ryzyka w tej warstwie.", en: "No strong risk in this layer." },
    layerDomain: { pl: "Domena", en: "Domain" },
    layerBrand: { pl: "Marka", en: "Brand" },
    layerTechnical: { pl: "Techniczne", en: "Technical" },
    layerPayment: { pl: "Płatności", en: "Payment" },
    layerReputation: { pl: "Reputacja", en: "Reputation" },
    layerPressure: { pl: "Presja", en: "Pressure" },
    layerConnection: { pl: "Połączenie", en: "Connection" },
    layerForms: { pl: "Formularze", en: "Forms" },
    layerLinks: { pl: "Linki", en: "Links" },
    noMajorRisks: { pl: "Nie widać mocnych alarmów. Przed płatnością nadal sprawdź dane sprzedawcy.", en: "No major alerts visible. Still verify seller details before payment." },
    domainImpersonation: { pl: "podejrzenie podszywania", en: "possible impersonation" },
    officialBankDomain: { pl: "oficjalna domena banku", en: "official bank domain" },
    official: { pl: "oficjalna", en: "official" },
    unknownNeutral: { pl: "nieznana / neutralna", en: "unknown / neutral" },
    safe: { pl: "bezpieczne", en: "safe" },
    check: { pl: "do sprawdzenia", en: "check" },
    risky: { pl: "ryzykowne", en: "risky" },
    noFormRisk: { pl: "brak ryzyk", en: "no risk" },
    warning: { pl: "uwaga", en: "warning" },
    highRisk: { pl: "wysokie ryzyko", en: "high risk" },
    clean: { pl: "czyste", en: "clean" },
    checkLinks: { pl: "sprawdź linki", en: "check links" },
    smartReview: { pl: "Inteligentna ocena", en: "Smart Review" },
    localMode: { pl: "lokalnie", en: "local" },
    detectedContext: { pl: "Kontekst", en: "Context" },
    confidence: { pl: "Pewność", en: "Confidence" },
    aiContext: { pl: "kontekst strony", en: "page context" },
    aiRisks: { pl: "Realne ryzyka", en: "Real risks" },
    aiFalsePositives: { pl: "Nie zawyżać ryzyka za", en: "Do not over-penalize" },
    aiChecks: { pl: "Sprawdź ręcznie", en: "Manual checks" }
  };
  return messages[key]?.[lang] || messages[key]?.en || key;
}

function formatReport(result) {
  const { snapshot, scoring, allSignals, pageType } = result;
  const contextLabel = lang === "pl" ? pageTypeLabel(pageType) : (pageType?.label || "General website");
  const contextReason = localizeFreeText(pageType?.reason || "Automatic context scan.");
  return [
    lang === "pl" ? `Raport LegitLens: ${snapshot.url}` : `LegitLens report: ${snapshot.url}`,
    lang === "pl" ? `Wykryty kontekst: ${contextLabel} - ${contextReason}` : `Detected context: ${contextLabel} - ${contextReason}`,
    lang === "pl" ? `Wynik: ${scoring.score}/100 - ${statusLabel(scoring.status)}` : `Score: ${scoring.score}/100 - ${scoring.status}`,
    lang === "pl" ? `Warstwy: ${JSON.stringify(scoring.layers)}` : `Layers: ${JSON.stringify(scoring.layers)}`,
    "",
    lang === "pl" ? "Najważniejsze ryzyka:" : "Top risks:",
    ...scoring.explainability.topRisks.map((item) => {
      const translated = translateSignal(item);
      return `- ${translated.title}: ${translated.shortExplanation}${item.evidence ? ` (${translateEvidence(item.evidence)})` : ""}`;
    }),
    "",
    lang === "pl" ? "Najważniejsze plusy:" : "Top positives:",
    ...scoring.explainability.topPositiveSignals.map((item) => {
      const translated = translateSignal(item);
      return `- ${translated.title}: ${translated.shortExplanation}${item.evidence ? ` (${translateEvidence(item.evidence)})` : ""}`;
    }),
    "",
    lang === "pl" ? "Do sprawdzenia ręcznie:" : "Manual checks:",
    ...scoring.explainability.manualChecks.map((item) => `- ${localizeFreeText(item)}`),
    "",
    lang === "pl" ? "Wszystkie sygnały:" : "All signals:",
    ...allSignals.map((item) => {
      const translated = translateSignal(item);
      return `- [${item.severity}] ${translated.title}: ${translateEvidence(item.evidence)}`;
    })
  ].join("\n");
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function collectPageSnapshot() {
  const pageUrl = new URL(location.href);
  const cssEscape = (value) => (globalThis.CSS?.escape ? CSS.escape(value) : String(value).replace(/[^a-zA-Z0-9_-]/g, "\\$&"));
  const visibleText = (node) => (node?.innerText || node?.textContent || "").replace(/\s+/g, " ").trim();

  const selectorFor = (node) => {
    try {
      if (!node || node.nodeType !== Node.ELEMENT_NODE) return "";
      if (node.id) return `#${cssEscape(node.id)}`;
      const path = [];
      let current = node;
      while (current && current.nodeType === Node.ELEMENT_NODE && path.length < 5) {
        let part = current.tagName.toLowerCase();
        if (current.classList?.length) part += `.${[...current.classList].slice(0, 2).map(cssEscape).join(".")}`;
        const parent = current.parentElement;
        if (parent) {
          const siblings = [...parent.children].filter((item) => item.tagName === current.tagName);
          if (siblings.length > 1) part += `:nth-of-type(${siblings.indexOf(current) + 1})`;
        }
        path.unshift(part);
        current = current.parentElement;
      }
      return path.join(" > ");
    } catch {
      return "";
    }
  };

  const absoluteUrl = (value) => {
    try {
      return new URL(value, location.href);
    } catch {
      return null;
    }
  };

  const isTiny = (node) => {
    try {
      const style = getComputedStyle(node);
      const rect = node.getBoundingClientRect();
      return Number.parseFloat(style.fontSize) < 11 || rect.width < 24 || rect.height < 10 || style.opacity === "0";
    } catch {
      return false;
    }
  };

  const safeQuery = (selector, limit) => {
    try {
      return [...document.querySelectorAll(selector)].slice(0, limit);
    } catch {
      return [];
    }
  };

  const links = safeQuery("a[href]", 500).map((link) => {
    const url = absoluteUrl(link.getAttribute("href"));
    return {
      href: url?.href || link.getAttribute("href") || "",
      hostname: url?.hostname || "",
      external: Boolean(url && url.hostname !== location.hostname),
      text: visibleText(link).slice(0, 180),
      selector: selectorFor(link),
      isVisuallyTiny: isTiny(link)
    };
  });

  const buttons = safeQuery("button, [role='button'], input[type='submit'], a[href]", 300).map((button) => {
    const url = button.href ? absoluteUrl(button.href) : null;
    return {
      text: visibleText(button) || button.value || button.getAttribute("aria-label") || "",
      href: url?.href || "",
      hostname: url?.hostname || "",
      external: Boolean(url && url.hostname !== location.hostname),
      selector: selectorFor(button)
    };
  });

  const forms = safeQuery("form", 80).map((form) => {
    const actionUrl = absoluteUrl(form.getAttribute("action") || location.href);
    const fields = safeElements(form, "input, select, textarea").map((field) => ({
      type: field.getAttribute("type") || field.tagName.toLowerCase(),
      name: field.getAttribute("name") || field.id || "",
      label: field.getAttribute("aria-label") || field.placeholder || ""
    }));
    const formText = visibleText(form);
    const isSensitive =
      fields.some((field) => /password|card|credit|cvv|cvc|pesel|ssn|document|iban|account|konto/i.test(`${field.type} ${field.name} ${field.label}`)) ||
      /login|checkout|payment|platn|zamow|order/i.test(formText);
    return {
      action: actionUrl?.href || "",
      isHttpsAction: actionUrl?.protocol === "https:",
      method: form.method || "get",
      selector: selectorFor(form),
      fields,
      isSensitive,
      nearbyText: formText.slice(0, 500)
    };
  });

  const elements = safeQuery("section, div, aside, header, footer, dialog, [class], [id]", 700).map((element) => ({
    text: visibleText(element).slice(0, 240),
    className: String(element.className || ""),
    id: element.id || "",
    selector: selectorFor(element),
    hasLink: Boolean(safeElements(element, "a[href]").length)
  }));

  const iframes = safeQuery("iframe[src]", 80).map((frame) => {
    const url = absoluteUrl(frame.getAttribute("src"));
    return {
      src: url?.href || frame.getAttribute("src") || "",
      hostname: url?.hostname || "",
      selector: selectorFor(frame)
    };
  });
  const compactTexts = (selector, limit, pattern) => safeQuery(selector, limit)
    .map((node) => visibleText(node).slice(0, 180))
    .filter((value) => value && pattern.test(value))
    .slice(0, 12);
  const offerProfile = {
    struckPrices: compactTexts("del, s, strike, [class*='old-price'], [class*='compare-at'], [class*='regular-price']", 100, /\d[\d\s,.]*\s?(?:zł|zl|pln|eur|usd|gbp|€|\$)/i),
    packageOptions: compactTexts("label, option, [role='radio'], [class*='variant'], [class*='bundle'], [class*='package']", 260, /\b(?:1|2|3|4)\s*(?:x|×|para|pary|par|sztuka|sztuki|sztuk|zestaw|zestawy)\b/i),
    countdownTexts: compactTexts("[class*='countdown'], [class*='timer'], [id*='countdown'], [id*='timer'], [data-countdown]", 80, /.+/),
    healthClaims: compactTexts("h1, h2, h3, p, li, strong, [class*='benefit']", 500, /polecane\s+przez\s+(?:ortoped|lekarz|specjalist)|natychmiastowa\s+ulga|łagodz|lagodz|redukcj[ae]\s+nacisku|korekcj[ae]\s+postawy/i),
    socialProofClaims: compactTexts("h1, h2, h3, p, li, strong, [class*='review'], [class*='social-proof']", 500, /\d{3,}\+?\s+(?:zadowolonych\s+)?klient|(?:opinie|recenzje|reviews?)\s*[:(]?\s*\d{3,}/i)
  };

  return {
    url: location.href,
    protocol: location.protocol,
    hostname: location.hostname,
    title: document.title,
    text: visibleText(document.body).slice(0, 50000),
    footerText: visibleText(document.querySelector("footer")).slice(0, 3000),
    links,
    buttons,
    forms,
    iframes,
    elements,
    paragraphs: safeQuery("p, li, article", 300).map((item) => ({ text: visibleText(item), selector: selectorFor(item) })),
    images: [...document.images].slice(0, 200).map((img) => ({ src: img.currentSrc || img.src, alt: img.alt || "", selector: selectorFor(img) })),
    meta: safeQuery("meta", 120).map((meta) => ({ name: meta.name || meta.property || "", content: meta.content || "" })),
    offerProfile,
    resources: collectResources(),
    collectedAt: new Date().toISOString(),
    origin: pageUrl.origin
  };

  function safeElements(root, selector) {
    try {
      return [...root.querySelectorAll(selector)];
    } catch {
      return [];
    }
  }

  function collectResources() {
    const performanceResources = performance
      .getEntriesByType("resource")
      .slice(0, 400)
      .map((item) => ({ url: item.name, type: item.initiatorType || "resource" }));
    const domResources = [
      ...safeQuery("script[src]", 200).map((item) => ({ url: item.src, type: "script", selector: selectorFor(item) })),
      ...safeQuery("link[href]", 200).map((item) => ({ url: item.href, type: item.rel || "link", selector: selectorFor(item) })),
      ...safeQuery("img[src]", 200).map((item) => ({ url: item.currentSrc || item.src, type: "image", selector: selectorFor(item) }))
    ];
    return [...performanceResources, ...domResources].slice(0, 700);
  }
}
