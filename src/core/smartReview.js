import { translateEvidencePl, translateTextPl, translateTitlePl } from "./plTranslations.js";

const CRITICAL_IDS = /impersonation|seed|private-key|recovery|password|card|cvv|blik|sms|http-page|sensitive-form-http|punycode|executable|ip-address|external-checkout|polish-scam|brand-text|courier-payment|sensitive-data-mismatch|crypto-wallet/i;
const SOFT_IDS = /heavy-caps|many-exclamations|passive-mixed-content|thin-page|language-mix|missing|not-found|reviews-not-found|footer-details|email|phone|address|tax-id|typo-chaotic-domain-shape/i;

export function createSmartReview(result, lang = "pl") {
  const { snapshot, pageType, aiContext, scoring, allSignals, securityContext } = result;
  const pageKind = effectivePageKind(pageType, securityContext, aiContext);
  const risks = allSignals.filter((item) => item.type === "warning" || item.type === "danger");
  const positives = allSignals.filter((item) => item.type === "positive");
  const criticalRisks = risks.filter((item) => isHardCriticalRisk(item, allSignals, pageKind));
  const hardScam = hasHardScamEvidence(allSignals, pageKind);
  const meaningfulRisks = risks
    .filter((item) => isMeaningfulRisk(item, pageKind))
    .sort((a, b) => importance(b, pageKind) - importance(a, pageKind))
    .slice(0, 3);
  const ignoredNoise = risks
    .filter((item) => isLikelyFalsePositive(item, pageKind))
    .sort((a, b) => Math.abs(b.scoreImpact || 0) - Math.abs(a.scoreImpact || 0))
    .slice(0, 2);

  const suggestedScore = adjustScore(scoring.score, {
    pageKind,
    risks,
    criticalRisks,
    meaningfulRisks,
    ignoredNoise,
    securityContext,
    positives,
    hardScam
  });

  return {
    contextLabel: labelFor(pageKind, lang),
    contextConfidence: contextConfidence({ ...pageType, effectiveType: pageKind, aiContext }, risks),
    suggestedScore,
    verdict: verdictFor(suggestedScore),
    summary: summaryFor({ pageKind, meaningfulRisks, criticalRisks, hardScam, snapshot }, lang),
    importantRiskSignals: meaningfulRisks,
    positiveSignals: selectPositiveSignals(positives, pageKind),
    importantRisks: uniqueText(meaningfulRisks.map((item) => explainRisk(item, lang))),
    falsePositiveNotes: uniqueText(ignoredNoise.map((item) => explainNoise(item, pageKind, lang))),
    scoreDrivers: buildScoreDrivers({ pageKind, meaningfulRisks, ignoredNoise, positives, lang }),
    manualChecks: manualChecksFor({ pageKind, criticalRisks, hardScam, snapshot }, lang),
    finalRecommendation: recommendationFor({ pageKind, suggestedScore, meaningfulRisks, criticalRisks, hardScam }, lang)
  };
}

function adjustScore(baseScore, context) {
  const { pageKind, risks, criticalRisks, meaningfulRisks, ignoredNoise, securityContext, positives, hardScam } = context;
  const officialKnown = securityContext?.bankingContext?.isOfficialBankingDomain || securityContext?.platformContext?.officialPlatform;
  if (officialKnown) return 100;
  if (hardScam) return 0;
  let score = baseScore;

  const noisePenalty = ignoredNoise.reduce((sum, item) => sum + Math.abs(item.scoreImpact || 0) * (item.confidence || 0.5), 0);
  if (["content", "portfolio", "generic", "app", "business"].includes(pageKind)) {
    score += Math.min(10, Math.round(noisePenalty));
  }

  if (pageKind === "ecommerce") {
    const hasTrustPositive = positives.some((item) => /email|phone|address|identifier|legal|delivery|return|footer/i.test(`${item.id} ${item.title}`));
    if (!hasTrustPositive) score = Math.min(score, 72);
  }

  if (pageKind === "login" || pageKind === "checkout") score = Math.min(score, 82);

  if (securityContext?.bankingContext?.isOfficialBankingDomain || securityContext?.platformContext?.officialPlatform) score += 4;

  if (pageKind === "officialBanking" || pageKind === "officialPayment") {
    score += 8;
    if (!criticalRisks.length) score = Math.max(score, 92);
  }

  if (meaningfulRisks.length === 0 && criticalRisks.length === 0) score += pageKind === "ecommerce" ? 4 : 8;

  if (!officialKnown && ["content", "portfolio", "generic", "app", "business"].includes(pageKind)) {
    score = Math.min(score, 94);
  }

  if (criticalRisks.length) score -= Math.min(50, criticalRisks.length * 18);
  if (criticalRisks.some((item) => /impersonation|seed|password|card|cvv|sensitive-form-http/i.test(item.id))) score = Math.min(score, 25);
  if (criticalRisks.some((item) => /polish-scam|courier-payment|sensitive-data-mismatch/i.test(item.id))) score = Math.min(score, 20);
  if (risks.some((item) => item.id === "connection-http-page") && (pageKind === "login" || pageKind === "checkout")) score = Math.min(score, 25);

  return Math.max(0, Math.min(100, Math.round(score)));
}

function hasHardScamEvidence(signals, pageKind) {
  const hasSensitiveForm = signals.some((item) =>
    /forms-password|forms-login|forms-code|forms-card|forms-seed|connection-sensitive-form-http/i.test(item.id)
  );
  const fakeBank = signals.some((item) => item.id === "banking-possible-impersonation");
  const brandImpersonation = signals.some((item) => item.id.startsWith("typo-brand-impersonation") && item.severity === "critical");
  const marketplaceOutside = signals.some((item) => /^platform-(marketplace|allegro)-outside-payment/.test(item.id));
  const hardPolishScam = signals.some((item) =>
    /^polish-scam-(blik-code|bank-data-request|small-surcharge|parcel-phishing|account-block)|^ai-context-courier-payment-mismatch/.test(item.id) &&
    item.severity === "critical"
  );
  if (signals.some((item) => item.id.startsWith("forms-seed-phrase"))) return true;
  if (signals.some((item) => item.id.startsWith("forms-login-on-impersonation-domain"))) return true;
  if (signals.some((item) => item.id.startsWith("forms-code-on-suspicious-domain"))) return true;
  if (signals.some((item) => item.id.startsWith("forms-password-http"))) return true;
  if (signals.some((item) => item.id.startsWith("forms-card-unknown-checkout") && item.severity === "critical")) return true;
  if (fakeBank && hasSensitiveForm) return true;
  if (brandImpersonation && hasSensitiveForm) return true;
  if (hardPolishScam && (hasSensitiveForm || marketplaceOutside || signals.some((item) => item.id.startsWith("polish-scam-small-surcharge") || item.id.startsWith("ai-context-courier-payment-mismatch")))) return true;
  if (signals.some((item) => item.id.startsWith("connection-sensitive-form-http")) && (pageKind === "login" || pageKind === "checkout")) return true;
  if (signals.some((item) => item.id.startsWith("browser-crypto-wallet-trap"))) return true;
  return false;
}

function isHardCriticalRisk(item, allSignals, pageKind) {
  if (item.severity !== "critical" && item.type !== "danger") return false;
  if (/forms-seed|forms-login-on-impersonation|forms-code-on-suspicious|forms-password-http|connection-sensitive-form-http|banking-possible-impersonation|typo-brand-impersonation|browser-crypto-wallet-trap/i.test(item.id)) return true;
  if (/polish-scam|courier-payment|platform-marketplace-outside-payment|platform-allegro-outside-payment/i.test(item.id)) {
    return hasHardScamEvidence(allSignals, pageKind) ||
      allSignals.some((signalItem) => /forms-password|forms-code|forms-card|forms-payment|polish-scam-small-surcharge|platform-marketplace-outside-payment|platform-allegro-outside-payment/i.test(signalItem.id));
  }
  return false;
}

function isMeaningfulRisk(item, pageKind) {
  if (item.severity === "critical" || item.severity === "high") return true;
  if (CRITICAL_IDS.test(item.id)) return true;
  if (/private-marketplace-caution|marketplace-outside-payment|allegro-outside-payment|customer-disclosure-weak|polish-scam|brand-text|courier-payment|sensitive-data-mismatch/i.test(item.id)) return true;
  if (isLikelyFalsePositive(item, pageKind)) return false;
  if (/domainSecuritySignals|sensitiveFormSecuritySignals/.test(item.category)) return true;
  if (/connectionSecuritySignals/.test(item.category)) return !/passive-mixed-content/i.test(item.id);
  if (/linkRiskSignals/.test(item.category)) return /shortener|executable|checkout|payment|login|ip-address|http/i.test(item.id) || Math.abs(item.scoreImpact || 0) >= 10;
  if (pageKind === "ecommerce") {
    return /dropshipping|delivery|return|payment|price|seller|legal|contact|review|email|phone|address|tax-id|identifier|company|footer/i.test(`${item.id} ${item.title}`);
  }
  return Math.abs(item.scoreImpact || 0) >= 10;
}

function isLikelyFalsePositive(item, pageKind) {
  if (!SOFT_IDS.test(item.id)) return false;
  if (pageKind === "login" || pageKind === "checkout" || pageKind === "officialBanking" || pageKind === "banking") return false;
  if (pageKind === "ecommerce" && /email|phone|address|tax-id|legal|return|delivery/i.test(item.id)) return false;
  return true;
}

function importance(item, pageKind) {
  const severity = { critical: 100, high: 75, medium: 38, low: 10 }[item.severity] || 0;
  let value = severity + Math.abs(item.scoreImpact || 0) * 1.5 + (item.confidence || 0) * 10;
  if (CRITICAL_IDS.test(item.id)) value += 40;
  if (/private-marketplace-caution|marketplace-outside-payment|allegro-outside-payment|customer-disclosure-weak|polish-scam|brand-text|courier-payment|sensitive-data-mismatch/i.test(item.id)) value += 24;
  if (pageKind === "ecommerce" && /dropshipping|payment|checkout|seller|return|delivery|price/i.test(`${item.id} ${item.title}`)) value += 16;
  if (isLikelyFalsePositive(item, pageKind)) value -= 80;
  return value;
}

function buildScoreDrivers({ pageKind, meaningfulRisks, ignoredNoise, positives, lang }) {
  const positiveDrivers = selectPositiveSignals(positives, pageKind)
    .slice(0, 3)
    .map((item) => driverFromSignal(item, lang));

  const riskDrivers = meaningfulRisks
    .slice(0, 3)
    .map((item) => driverFromSignal(item, lang));

  const ignoredDrivers = ignoredNoise
    .slice(0, 2)
    .map((item) => explainNoise(item, pageKind, lang));

  return {
    raised: uniqueText(positiveDrivers),
    lowered: uniqueText(riskDrivers),
    ignored: uniqueText(ignoredDrivers)
  };
}

function selectPositiveSignals(positives, pageKind) {
  return positives
    .filter((item) => !isLowValuePositive(item, pageKind))
    .sort((a, b) => positiveImportance(b, pageKind) - positiveImportance(a, pageKind))
    .slice(0, 3);
}

function driverFromSignal(item, lang) {
  const title = lang === "pl" ? translateTitle(item.title) : item.title;
  const rawEvidence = item.evidence ? String(item.evidence) : "";
  const evidence = rawEvidence ? ` (${lang === "pl" ? translateEvidencePl(rawEvidence) : rawEvidence})` : "";
  const direction = item.type === "positive" ? "+" : "";
  const impact = Number.isFinite(item.scoreImpact) && item.scoreImpact !== 0 ? ` ${direction}${item.scoreImpact}` : "";
  return `${title}${impact}${evidence}`;
}

function positiveImportance(item, pageKind) {
  let value = Math.abs(item.scoreImpact || 0) * 1.4 + (item.confidence || 0) * 8;
  if (/official|https|domain|owner|established|email|phone|address|identifier|privacy|terms|delivery|return|disclosure|customer/i.test(`${item.id} ${item.title}`)) value += 16;
  if (pageKind === "content" && /company|review|ecommerce/i.test(item.category)) value -= 12;
  return value;
}

function isLowValuePositive(item, pageKind) {
  if (pageKind === "content" && /prices|reviews|product/i.test(`${item.id} ${item.title}`)) return true;
  return item.type !== "positive" || Math.abs(item.scoreImpact || 0) < 3;
}

function contextConfidence(pageType, risks) {
  if (pageType?.effectiveType === "officialBanking") return 0.97;
  if (pageType?.effectiveType === "officialPayment") return 0.96;
  if (pageType?.effectiveType === "officialPlatform") return 0.92;
  if (pageType?.effectiveType === "banking") return 0.92;
  if (pageType?.aiContext?.confidence && pageType.aiContext.confidence >= 0.78) return pageType.aiContext.confidence;
  const scores = Object.values(pageType?.scores || {});
  const ordered = [...scores].sort((a, b) => b - a);
  const best = ordered[0] || 0;
  const second = ordered[1] || 0;
  let confidence = best ? 0.55 + Math.min(0.35, (best - second) * 0.06) : 0.45;
  if (risks.some((item) => CRITICAL_IDS.test(item.id))) confidence += 0.08;
  return Math.max(0.35, Math.min(0.96, Number(confidence.toFixed(2))));
}

function labelFor(pageKind, lang) {
  const labels = {
    pl: {
      officialBanking: "Oficjalna strona banku",
      officialPayment: "Oficjalna strona płatności",
      officialPlatform: "Oficjalna platforma",
      banking: "Bankowość lub finanse",
      checkout: "Płatność lub checkout",
      login: "Logowanie lub konto",
      payment: "Płatność",
      marketplace: "Marketplace",
      courier: "Kurier / przesyłka",
      ecommerce: "Sklep lub produkt",
      app: "Aplikacja webowa",
      portfolio: "Portfolio",
      business: "Strona firmowa",
      content: "Portal lub treści",
      generic: "Zwykła strona"
    },
    en: {
      officialBanking: "Official banking website",
      officialPayment: "Official payment website",
      officialPlatform: "Official platform",
      banking: "Banking or finance",
      checkout: "Checkout or payment",
      login: "Login or account",
      payment: "Payment",
      marketplace: "Marketplace",
      courier: "Courier or parcel",
      ecommerce: "Shop or product",
      app: "Web app",
      portfolio: "Portfolio",
      business: "Business website",
      content: "Content or news",
      generic: "General website"
    }
  };
  return labels[lang]?.[pageKind] || labels.en[pageKind] || labels.en.generic;
}

function effectivePageKind(pageType, securityContext, aiContext) {
  if (securityContext?.bankingContext?.isOfficialBankingDomain) {
    const officialName = securityContext.bankingContext.officialBank || "";
    if (/PayPal|PayU|Przelewy24|Blik|Tpay/i.test(officialName)) return "officialPayment";
    return "officialBanking";
  }
  if (securityContext?.platformContext?.officialPlatform) {
    if (isNewsLikeOfficialPlatform(securityContext.platformContext.officialPlatform) && (pageType?.type === "content" || ["news", "article", "blog", "gaming"].includes(aiContext?.type))) {
      return "content";
    }
    return "officialPlatform";
  }
  if (securityContext?.bankingContext?.bankIntent || securityContext?.sensitiveCategories?.includes("banking")) return "banking";
  if (pageType?.type === "ecommerce" && ["login", "payment", "banking", "courier"].includes(aiContext?.type) && !securityContext?.possibleBrandImpersonation) {
    return "ecommerce";
  }
  if (aiContext?.type && aiContext.confidence >= 0.68 && aiContext.type !== "generic") {
    if (["searchEngine", "wiki", "news", "article", "blog", "forum", "documentation", "gaming", "streaming", "education", "entertainment"].includes(aiContext.type)) return "content";
    if (["productivityApp", "saas", "aiTool", "developerTools", "hosting"].includes(aiContext.type)) return "app";
    return aiContext.type;
  }
  return pageType?.type || "generic";
}

function isNewsLikeOfficialPlatform(name = "") {
  return /Niebezpiecznik|Sekurak|Zaufana Trzecia Strona|Onet|WP|Interia|TVN24|Money|Benchmark|Gry-Online|Spider|Business Insider|Dziennik Naukowy/i.test(name);
}

function verdictFor(score) {
  if (score <= 30) return "High risk";
  if (score <= 60) return "Suspicious";
  if (score <= 80) return "Mostly safe";
  return "Safe";
}

function summaryFor({ pageKind, meaningfulRisks, criticalRisks, hardScam, snapshot }, lang) {
  if (lang === "en") {
    if (hardScam) return "Strong phishing indicators were found. Do not enter data or pay on this page.";
    if (criticalRisks.length) return "Strong risk signals were found, so do not use this page for sensitive actions.";
    if (meaningfulRisks.length) return "The page is usable, but a few checks matter before trusting it.";
    if (pageKind === "courier") return "This looks like a courier or parcel page, so payment and login requests deserve extra caution.";
    if (pageKind === "marketplace") return "This looks like a marketplace page; keep payment and messages inside the platform.";
    return `${snapshot.hostname} matches a ${labelFor(pageKind, "en").toLowerCase()} and no major visible risk stands out.`;
  }
  if (hardScam) return "Wykryto mocne sygnały wyłudzenia. Nie wpisuj danych i nie płać na tej stronie.";
  if (criticalRisks.length) return "Wykryto mocne sygnały ryzyka. Nie używaj tej strony do danych wrażliwych.";
  if (meaningfulRisks.length) return "Strona wygląda używalnie, ale kilka rzeczy warto sprawdzić przed zaufaniem.";
  if (pageKind === "courier") return "To wygląda jak strona kuriera lub przesyłki, więc płatności i logowanie wymagają dodatkowej ostrożności.";
  if (pageKind === "marketplace") return "To wygląda jak marketplace; trzymaj płatność i wiadomości wewnątrz platformy.";
  return `${snapshot.hostname} pasuje do typu: ${labelFor(pageKind, "pl").toLowerCase()}, bez mocnych alarmów.`;
}

function explainRisk(item, lang) {
  if (lang === "pl") {
    const detail = item.evidence ? translateEvidencePl(item.evidence) : translateText(item.shortExplanation) || "widoczny sygnał";
    return `${translateTitle(item.title)}: ${detail}`;
  }
  if (lang === "en") return `${item.title}: ${item.evidence || item.shortExplanation || "visible signal"}`;
  return `${translateTitle(item.title)}: ${item.evidence || translateText(item.shortExplanation) || "widoczny sygnał"}`;
}

function explainNoise(item, pageKind, lang) {
  if (lang === "en") {
    if (/heavy-caps|many-exclamations/i.test(item.id)) return "Uppercase or punctuation can be normal styling in this context.";
    if (/passive-mixed-content/i.test(item.id)) return "Passive image mixed content is a technical issue, not strong fraud proof.";
    if (/missing|not-found|email|phone|address|tax-id/i.test(item.id)) return "Missing company data is less important for this page type.";
    return `${item.title} is not a primary risk for this context.`;
  }
  if (/heavy-caps|many-exclamations/i.test(item.id)) return "Wielkie litery albo interpunkcja mogą być zwykłym stylem tej strony.";
  if (/passive-mixed-content/i.test(item.id)) return "Pasywny mixed content obrazków to problem techniczny, ale nie mocny dowód oszustwa.";
  if (/missing|not-found|email|phone|address|tax-id/i.test(item.id)) return "Brak danych firmowych ma mniejsze znaczenie dla tego typu strony.";
  return `${translateTitle(item.title)} nie jest głównym ryzykiem w tym kontekście.`;
}

function manualChecksFor({ pageKind, criticalRisks, hardScam, snapshot }, lang) {
  if (lang === "en") {
    if (hardScam) return ["Leave the page for payments and logins.", "Open the service by typing its official address manually.", "Do not enter passwords, SMS/BLIK codes, card data or wallet recovery phrases."];
    if (criticalRisks.length) return ["Do not enter passwords, SMS/BLIK codes or card data.", "Open the service manually from its official address.", "Verify the domain letter by letter."];
    if (pageKind === "officialBanking") return ["Use bookmarks or type the bank address manually.", "Do not log in from links in messages.", "Check HTTPS before entering credentials."];
    if (pageKind === "officialPayment") return ["Check that the payment domain matches the provider.", "Do not follow payment links from suspicious messages.", "Review the seller before paying."];
    if (pageKind === "ecommerce") return ["Check seller identity, delivery and returns.", "Keep payment on trusted providers.", "Look for independent reviews outside the site."];
    if (pageKind === "marketplace") return ["Keep payment and messages inside the platform.", "Do not send BLIK codes or direct bank transfers outside the platform.", "Check seller history and delivery terms."];
    if (pageKind === "courier") return ["Track parcels only in the official courier app or website.", "Do not pay small surcharge links from messages.", "Do not enter card, BLIK or SMS codes unless the domain is official."];
    if (pageKind === "login") return ["Verify the domain before signing in.", "Avoid links from messages or ads.", "Check whether the login belongs to the expected service."];
    return ["Check external links before clicking.", "Do not share sensitive data if the page does not need it.", `Verify ${snapshot.hostname} outside this page if something feels off.`];
  }
  if (hardScam) return ["Opuść stronę przy płatności lub logowaniu.", "Otwórz usługę ręcznie, wpisując oficjalny adres.", "Nie wpisuj hasła, kodu SMS/BLIK, danych karty ani frazy odzyskiwania portfela."];
  if (criticalRisks.length) return ["Nie wpisuj haseł, kodów SMS/BLIK ani danych karty.", "Otwórz usługę ręcznie z oficjalnego adresu.", "Sprawdź domenę litera po literze."];
  if (pageKind === "officialBanking") return ["Korzystaj z zakładki albo wpisuj adres banku ręcznie.", "Nie loguj się z linków w wiadomościach.", "Sprawdź HTTPS przed wpisaniem danych."];
  if (pageKind === "officialPayment") return ["Sprawdź, czy domena płatności zgadza się z operatorem.", "Nie klikaj linków płatności z podejrzanych wiadomości.", "Zweryfikuj sprzedawcę przed zapłatą."];
  if (pageKind === "ecommerce") return ["Sprawdź sprzedawcę, dostawę i zwroty.", "Płać tylko przez zaufanych operatorów.", "Poszukaj opinii poza tą stroną."];
  if (pageKind === "marketplace") return ["Trzymaj płatność i wiadomości wewnątrz platformy.", "Nie wysyłaj kodów BLIK ani przelewów bezpośrednich poza platformą.", "Sprawdź historię sprzedawcy i zasady dostawy."];
  if (pageKind === "courier") return ["Śledź paczki tylko w oficjalnej aplikacji lub na stronie kuriera.", "Nie opłacaj małych dopłat z linków w wiadomościach.", "Nie wpisuj karty, BLIK ani kodu SMS, jeśli domena nie jest oficjalna."];
  if (pageKind === "login") return ["Sprawdź domenę przed logowaniem.", "Unikaj linków z wiadomości i reklam.", "Upewnij się, że logowanie należy do oczekiwanej usługi."];
  return ["Sprawdź linki zewnętrzne przed kliknięciem.", "Nie podawaj danych wrażliwych, jeśli strona ich realnie nie potrzebuje.", `Zweryfikuj ${snapshot.hostname} poza stroną, jeśli coś wygląda dziwnie.`];
}

function recommendationFor({ pageKind, suggestedScore, meaningfulRisks, criticalRisks, hardScam }, lang) {
  if (lang === "en") {
    if (hardScam) return "Treat this page as unsafe. Leave it and verify the real service elsewhere.";
    if (criticalRisks.length) return "Leave the page for sensitive actions.";
    if (pageKind === "officialBanking") return "The domain is official, but keep normal banking caution.";
    if (pageKind === "officialPayment") return "The payment domain is official, but still verify the seller and amount.";
    if (pageKind === "ecommerce" && suggestedScore < 80) return "Verify seller and payment details before buying.";
    if (pageKind === "marketplace") return "Stay inside the marketplace rules and verify seller behavior.";
    if (pageKind === "courier") return "Use the official courier app/site for tracking and payments.";
    if (meaningfulRisks.length) return "Resolve the listed checks before trusting the page.";
    return "No urgent action needed; stay careful with forms and external links.";
  }
  if (hardScam) return "Traktuj tę stronę jako niebezpieczną. Opuść ją i sprawdź prawdziwą usługę poza tym adresem.";
  if (criticalRisks.length) return "Nie używaj tej strony do działań wrażliwych.";
  if (pageKind === "officialBanking") return "Domena jest oficjalna, ale zachowaj standardową ostrożność bankową.";
  if (pageKind === "officialPayment") return "Domena płatności jest oficjalna, ale sprawdź sprzedawcę i kwotę.";
  if (pageKind === "ecommerce" && suggestedScore < 80) return "Przed zakupem sprawdź sprzedawcę i płatność.";
  if (pageKind === "marketplace") return "Trzymaj się zasad marketplace'u i sprawdź zachowanie sprzedawcy.";
  if (pageKind === "courier") return "Do śledzenia i płatności używaj oficjalnej aplikacji lub strony kuriera.";
  if (meaningfulRisks.length) return "Sprawdź wymienione punkty, zanim zaufasz stronie.";
  return "Brak pilnych alarmów; uważaj tylko na formularze i linki zewnętrzne.";
}

function translateTitle(title = "") {
  const shared = translateTitlePl(title);
  if (shared !== String(title || "")) return shared;
  if (DOMAIN_INTEL_TITLE_TRANSLATIONS[title]) return DOMAIN_INTEL_TITLE_TRANSLATIONS[title];
  const map = {
    "Official domain detected": "Wykryto oficjalną domenę",
    "Possible fake banking domain": "Możliwa fałszywa domena bankowa",
    "Financial page is not on an official banking domain": "Strona finansowa poza oficjalną domeną",
    "Sensitive page uses HTTP": "Strona wrażliwa używa HTTP",
    "Sensitive form submits over HTTP": "Formularz wrażliwy wysyła dane przez HTTP",
    "Risky executable download link": "Ryzykowny plik do pobrania",
    "Shortened links detected": "Wykryto skrócone linki",
    "Shortened link used near login or payment": "Skrócony link przy logowaniu lub płatności",
    "Punycode domain detected": "Wykryto domenę punycode",
    "Mixed content detected": "Wykryto mixed content",
    "Login form on possible impersonation domain": "Logowanie na domenie podszywającej się",
    "Form lacks nearby privacy explanation": "Brak informacji o prywatności przy formularzu"
  };
  return map[title] || title;
}

const DOMAIN_INTEL_TITLE_TRANSLATIONS = {
  "Very fresh domain": "Bardzo swieza domena",
  "Fresh domain": "Swieza domena",
  "Established domain": "Domena istnieje od dawna",
  "Domain owner not visible in public data": "Wlasciciel domeny niewidoczny publicznie",
  "Domain owner visible": "Wlasciciel domeny widoczny",
  "Registrar information found": "Znaleziono informacje o rejestratorze",
  "Domain age not checked": "Nie sprawdzono wieku domeny"
};

function translateText(text = "") {
  const shared = translateTextPl(text);
  if (shared !== String(text || "")) return shared;
  const map = {
    "This page uses HTTPS, but HTTPS alone does not prove the site is legitimate.": "Strona używa HTTPS, ale sama kłódka nie oznacza, że strona jest prawdziwa.",
    "The page links to a downloadable file type often used to distribute malware.": "Strona linkuje do typu pliku często używanego do złośliwego oprogramowania.",
    "The page looks financial or payment-related, but its domain is not in the official banking/payment allowlist.": "Strona wygląda na finansową lub płatniczą, ale domeny nie ma na oficjalnej liście banków i płatności."
  };
  return map[text] || text;
}

function uniqueText(items) {
  return [...new Set(items.filter(Boolean))];
}
