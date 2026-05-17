import { signal } from "./signal.js";
import { sanitizeSnapshotForAi } from "../security/privacySanitizer.js";
import { isOfficialHost } from "../security/urlTools.js";
import { PLATFORM_REGISTRY } from "../security/registry.js";

const CONTEXT_LABELS = {
  banking: "Banking or finance",
  payment: "Payment flow",
  login: "Login or account",
  marketplace: "Marketplace",
  courier: "Courier or parcel",
  ecommerce: "Shop or product",
  saas: "SaaS or online service",
  aiTool: "AI tool",
  news: "News portal",
  article: "Article",
  blog: "Blog",
  wiki: "Wiki or encyclopedia",
  searchEngine: "Search engine",
  documentation: "Documentation",
  streaming: "Streaming platform",
  forum: "Forum",
  gaming: "Gaming website",
  community: "Community",
  education: "Education",
  government: "Government",
  healthcare: "Healthcare",
  crypto: "Crypto",
  socialMedia: "Social media",
  support: "Support or helpdesk",
  tracking: "Tracking page",
  downloads: "Downloads",
  hosting: "Hosting or developer platform",
  developerTools: "Developer tools",
  productivityApp: "Productivity app",
  entertainment: "Entertainment",
  content: "Content or news",
  portfolio: "Portfolio",
  app: "Web app",
  business: "Business website",
  generic: "General website"
};

const INFORMATIONAL_CONTEXTS = new Set([
  "content",
  "news",
  "article",
  "blog",
  "wiki",
  "forum",
  "documentation",
  "searchEngine",
  "education",
  "gaming",
  "community",
  "entertainment"
]);

export function isInformationalContext(type = "") {
  return INFORMATIONAL_CONTEXTS.has(type);
}

export function analyzeAiContext(snapshot, { pageType, securityContext } = {}) {
  const sanitized = sanitizeSnapshotForAi(snapshot);
  const text = fold(buildContextText(sanitized));
  const hostname = fold(snapshot.hostname || "");
  const scores = scoreContexts({ snapshot, sanitized, text, hostname, pageType, securityContext });
  const ranked = Object.entries(scores).sort((a, b) => b[1] - a[1]);
  const [type, bestScore] = ranked[0] || ["generic", 1];
  const secondScore = ranked[1]?.[1] || 0;
  const confidence = Math.max(0.42, Math.min(0.96, Number((0.5 + Math.min(0.34, (bestScore - secondScore) * 0.055) + Math.min(0.12, bestScore * 0.012)).toFixed(2))));
  const reasons = contextReasons(type, text, sanitized, securityContext);
  const signals = [
    signal({
      id: `ai-context-${type}`,
      category: "aiContextSignals",
      type: "info",
      severity: "low",
      scoreImpact: 0,
      title: "AI context classified page",
      shortExplanation: `Local context engine classified the page as ${CONTEXT_LABELS[type] || CONTEXT_LABELS.generic}.`,
      evidence: reasons.slice(0, 2).join("; ") || sanitized.hostname,
      confidence,
      recommendation: "Use this context to interpret risk signals, not as a standalone safety guarantee.",
      whyItMatters: "The same signal can mean different things on a bank login, marketplace offer, article or portfolio.",
      layer: "aiContextTrust"
    }),
    ...mismatchSignals({ snapshot, sanitized, text, type, pageType, securityContext })
  ];

  return {
    aiContext: {
      type,
      label: CONTEXT_LABELS[type] || CONTEXT_LABELS.generic,
      confidence,
      reasons,
      scores,
      sanitizedPreview: sanitized.text.slice(0, 420)
    },
    signals
  };
}

function scoreContexts({ snapshot, sanitized, text, hostname, pageType, securityContext }) {
  const scores = buildScoreMap();
  const forms = snapshot.forms || [];
  const linksAndButtons = `${(snapshot.links || []).map((link) => `${link.text || ""} ${link.href || ""}`).join(" ")} ${(snapshot.buttons || []).map((button) => `${button.text || ""} ${button.href || ""}`).join(" ")}`;
  const foldedActions = fold(linksAndButtons);
  const hostAndPath = `${hostname} ${safePath(snapshot.url || "")}`;
  const officialPlatform = securityContext?.platformContext?.officialPlatform || "";
  const platform = PLATFORM_REGISTRY.find((item) => item.name === officialPlatform);
  const officialCourierPlatform = /InPost|DPD|DHL|Orlen Paczka|Poczta Polska/i.test(officialPlatform);

  if (securityContext?.bankingContext?.isOfficialBankingDomain || securityContext?.sensitiveCategories?.includes("banking")) scores.banking += 8;
  if (/\b(bankowosc|bankowość|konto bankowe|rachunek bankowy|logowanie do banku|bank internetowy|blik|payu|przelewy24|tpay|paypal|karta platnicza|kod sms|iban)\b/.test(text)) scores.banking += 4;
  if (forms.some((form) => /password|haslo|login|kod sms|blik|iban|cvv|card/i.test(formSource(form)))) scores.login += 6;
  if (/\b(zaloguj|logowanie|login|konto|sign in|account|przypomnij haslo)\b/.test(text)) scores.login += 4;
  if (/\b(checkout|platnosc|do zaplaty|zaplac|finalizuj|koszyk|zamowienie|order)\b/.test(`${text} ${foldedActions}`)) scores.payment += 5;
  if (/\b(numer karty|cvv|cvc|blik|kod sms|payu|przelewy24|tpay|paypal|stripe)\b/.test(`${text} ${foldedActions}`)) scores.payment += 4;
  if (/\b(allegro|olx|vinted|sprzedawca|kupujacy|oferta|ogloszenie|ochrona kupujacego|wiadomosc do sprzedajacego)\b/.test(text)) scores.marketplace += 5;
  if (platform?.marketplaceCaution) scores.marketplace += 8;
  const courierWords = /\b(inpost|dpd|dhl|orlen paczka|poczta polska|paczkomat|paczka|przesylka|kurier|tracking|sledzenie|odbierz paczke)\b/.test(text);
  const courierServiceContext = officialCourierPlatform || /\b(tracking|sledzenie|status przesylki|numer przesylki|paczkomat|odbierz paczke)\b/.test(text) || /\b(inpost|dpd|dhl|orlen|poczta)\b/.test(hostname);
  if (courierWords) scores.courier += courierServiceContext ? 6 : 1;
  if (officialCourierPlatform) scores.courier += 8;
  if (isSuspiciousCourierPaymentText(`${hostname} ${text}`, foldedActions)) scores.courier += 8;
  if (/\b(produkt|produkty|sklep|cena|koszyk|dodaj do koszyka|kup teraz|dostawa|zwrot|wariant|sku|pln|zl)\b/.test(`${text} ${foldedActions}`)) scores.ecommerce += 6;

  addInformationalScores(scores, { text, hostname, hostAndPath, snapshot });

  if (/\b(portfolio|projekty|github|linkedin|frontend|developer|programista|case study|cv|resume|automation|automatyzacja)\b/.test(text)) scores.portfolio += 7;
  if (/\b(dashboard|workspace|board|canvas|mind map|mindmap|tablica|notatki|zadania|kanban|app\.|share board)\b/.test(text)) {
    scores.app += 8;
    scores.productivityApp += 6;
  }
  if (/\b(uslugi|oferta|wycena|kontakt|firma|studio|agencja|konsultacja|realizacje|klienci)\b/.test(text)) scores.business += 4;

  if (pageType?.type && scores[pageType.type] !== undefined) scores[pageType.type] += 4;
  if (officialPlatform && !platform?.marketplaceCaution && /Google|Wikipedia|GitHub|YouTube|Twitch|OpenAI|Reddit|Discord|Microsoft|Apple/i.test(officialPlatform)) scores.content += 5;
  if (hostname.includes("github.io")) scores.portfolio += 3;
  if (isOfficialHost(snapshot.hostname || "", ["youtube.com", "twitch.tv"])) {
    scores.streaming += 6;
    scores.content += 4;
  }

  if ((scores.content >= 8 || scores.searchEngine >= 8 || scores.wiki >= 8 || scores.documentation >= 8 || scores.news >= 8) && !forms.some((form) => form.isSensitive)) {
    scores.banking = Math.max(0, scores.banking - 5);
    scores.payment = Math.max(0, scores.payment - 4);
    scores.courier = Math.max(0, scores.courier - 2);
  }
  if ((scores.app >= 8 || scores.productivityApp >= 8) && !forms.some((form) => /card|cvv|blik|iban/i.test(formSource(form)))) {
    scores.banking = Math.max(0, scores.banking - 5);
    scores.payment = Math.max(0, scores.payment - 3);
  }

  return scores;
}

function buildScoreMap() {
  return Object.fromEntries(Object.keys(CONTEXT_LABELS).map((key) => [key, key === "generic" ? 1 : 0]));
}

function addInformationalScores(scores, { text, hostname, hostAndPath, snapshot }) {
  const path = safePath(snapshot.url || "");
  if (/google\.[a-z.]+\/search|wyniki wyszukiwania|search results|szukaj w google|grafika|mapy/i.test(`${hostAndPath} ${text}`)) scores.searchEngine += 12;
  if (/wikipedia|wikimedia|wolna encyklopedia|encyklopedia|spis tresci|edytuj kod zrodlowy|haslo encyklopedyczne|leksykon/.test(text) || hostname.includes("wikipedia")) scores.wiki += 12;
  if (/\b(news|newsroom|wiadomosci|aktualnosci|archiwum wiadomosci)\b/.test(text)) scores.news += 6;
  if (/\b(article|artykul|artykuly|autor|opublikowano|czytaj)\b/.test(text)) scores.article += 5;
  if (/\b(blog|poradnik|recenzje|opinie|publicystyka)\b/.test(text)) scores.blog += 5;
  if (/\b(forum|dyskusja|thread|komentarze|community|spolecznosc)\b/.test(text)) scores.forum += 5;
  if (/\b(docs|documentation|dokumentacja|api reference|readme|developer guide|quickstart|sdk)\b/.test(text)) scores.documentation += 6;
  if (/\b(youtube|twitch|stream|subskrybuj|vod|live|na zywo|wideo|film)\b/.test(text)) scores.streaming += 6;
  if (/\b(gry|gaming|playstation|xbox|nintendo|steam|recenzje gier|poradniki do gier|gameplay)\b/.test(text)) scores.gaming += 5;
  if (/\b(szkola|kurs|uczelnia|student|studia|edukacja|learning|academy)\b/.test(text)) scores.education += 4;
  if (/gov\.pl|urzad|zus|obywatel|podatk|ministerstwo/.test(`${hostname} ${text}`)) scores.government += 7;
  if (/\b(zdrowie|medycz|lekarz|pacjent|recepta|apteka|doz|gemini)\b/.test(`${hostname} ${text}`)) scores.healthcare += 5;
  if (/\b(crypto|wallet|bitcoin|ethereum|metamask|seed phrase|private key)\b/.test(text)) scores.crypto += 7;
  if (/\b(facebook|instagram|tiktok|twitter|discord|reddit|profile|followers|obserwuj)\b/.test(`${hostname} ${text}`)) scores.socialMedia += 5;
  if (/\b(pomoc|help center|support|centrum pomocy|faq|kontakt z obsluga)\b/.test(text)) scores.support += 4;
  if (/\b(tracking|sledzenie|status przesylki|numer przesylki)\b/.test(text)) scores.tracking += 5;
  if (/\b(download|pobierz|release|installer|sterowniki|drivers)\b|\.exe|\.apk|\.msi/.test(text)) scores.downloads += 5;
  if (/\b(github|gitlab|repository|repozytorium|hosting|vercel|netlify|cloudflare|developer)\b/.test(`${hostname} ${text}`)) scores.hosting += 4;
  if (/\b(api|sdk|developer|programista|typescript|javascript|node|github|open source)\b/.test(text)) scores.developerTools += 4;
  if (/\b(film|muzyka|seriale|rozrywka|entertainment|gry|stream)\b/.test(text)) scores.entertainment += 3;
  if (/\b(chatgpt|openai|claude|gemini|ai assistant|sztuczna inteligencja|model ai)\b/.test(`${hostname} ${text}`)) scores.aiTool += 8;
  if (/\b(saas|subscription|plan|workspace|team|billing)\b|app\./.test(`${hostname} ${text}`)) scores.saas += 4;

  const strongestInfo = Math.max(scores.news, scores.article, scores.blog, scores.wiki, scores.searchEngine, scores.documentation, scores.forum, scores.gaming);
  if (strongestInfo) scores.content += strongestInfo;
  if (/\/wiki\//i.test(path)) scores.wiki += 5;
}

function mismatchSignals({ snapshot, sanitized, text, type, pageType, securityContext }) {
  const signals = [];
  const hostOfficial = Boolean(securityContext?.bankingContext?.isOfficialBankingDomain || securityContext?.platformContext?.officialPlatform);
  const forms = snapshot.forms || [];
  const sensitiveFields = forms.filter((form) => !isCommerceUtilityForm(form) && (form.isSensitive || /password|haslo|pesel|cvv|cvc|card|numer karty|blik|kod sms|iban/i.test(formSource(form))));
  const paymentFields = forms.filter((form) => /cvv|cvc|card|numer karty|blik|kod sms|iban/i.test(formSource(form)));
  const courierPayment = isSuspiciousCourierPaymentText(text, sanitized.links.map((link) => `${link.text} ${link.href}`).join(" "));
  const harmlessInfoContext = isInformationalContext(type) || type === "aiTool" || type === "streaming";
  const normalShopContext = ["ecommerce", "marketplace", "business"].includes(type) || pageType?.type === "ecommerce";

  if (sensitiveFields.length && ["content", "portfolio", "generic", "business", "wiki", "news", "article", "blog", "searchEngine"].includes(type) && !hostOfficial && !normalShopContext) {
    signals.push(signal({
      id: "ai-context-sensitive-data-mismatch",
      category: "aiContextSignals",
      type: "danger",
      severity: paymentFields.length ? "critical" : "high",
      scoreImpact: paymentFields.length ? -28 : -16,
      title: "Sensitive form does not match page context",
      shortExplanation: "The local context engine found sensitive data collection that does not fit the page type.",
      evidence: sanitized.forms.find((form) => form.isSensitive)?.nearbyText || "sensitive form fields",
      selector: sensitiveFields[0]?.selector || "",
      confidence: 0.78,
      recommendation: "Do not submit sensitive data until the domain and purpose are verified.",
      whyItMatters: "A normal article, portfolio or business page usually should not need banking or payment credentials.",
      layer: "formRisk"
    }));
  }

  if (courierPayment && !hostOfficial && !harmlessInfoContext && !normalShopContext) {
    signals.push(signal({
      id: "ai-context-courier-payment-mismatch",
      category: "aiContextSignals",
      type: "danger",
      severity: "critical",
      scoreImpact: -30,
      title: "Courier payment request on unofficial context",
      shortExplanation: "The page combines parcel/courier wording with payment or verification language outside a trusted context.",
      evidence: "courier + payment wording",
      confidence: 0.82,
      recommendation: "Do not pay from this page. Open the courier app or official website manually.",
      whyItMatters: "Fake delivery fee pages are one of the most common Polish phishing scenarios.",
      layer: "socialEngineeringTrust"
    }));
  }

  return signals;
}

function contextReasons(type, text, sanitized, securityContext) {
  const reasons = [];
  if (securityContext?.bankingContext?.isOfficialBankingDomain) reasons.push("official banking/payment domain");
  if (securityContext?.platformContext?.officialPlatform) reasons.push(`official platform: ${securityContext.platformContext.officialPlatform}`);
  if (type === "searchEngine") reasons.push("search-result layout and query context");
  if (type === "wiki") reasons.push("wiki/encyclopedia structure");
  if (type === "documentation") reasons.push("documentation or developer reference structure");
  if (type === "streaming") reasons.push("video/streaming platform structure");
  if (type === "gaming") reasons.push("gaming/news vocabulary");
  if (type === "aiTool") reasons.push("AI tool or assistant context");
  if (type === "productivityApp") reasons.push("workspace/productivity app structure");
  if (type === "courier" && /pacz|kurier|przesyl/.test(text)) reasons.push("parcel/courier language");
  if (type === "marketplace" && /sprzedawca|oferta|kupujacy|allegro|olx|vinted/.test(text)) reasons.push("marketplace seller/buyer language");
  if (type === "ecommerce" && /cena|koszyk|produkt|dostawa|zwrot/.test(text)) reasons.push("product, cart, delivery or return language");
  if ((type === "content" || isInformationalContext(type)) && /artykul|news|blog|wikipedia|czytaj|forum|recenzje/.test(text)) reasons.push("article/news/information structure");
  if ((type === "app" || type === "productivityApp") && /dashboard|workspace|board|canvas|notatki|zadania/.test(text)) reasons.push("workspace/app structure");
  if (type === "login" && sanitized.forms.some((form) => form.fields.some((field) => field.type === "password"))) reasons.push("password/login form");
  return reasons.length ? reasons : ["visible text and DOM structure"];
}

function buildContextText(sanitized) {
  const links = sanitized.links.map((link) => `${link.text} ${link.href}`).join(" ");
  const buttons = sanitized.buttons.map((button) => `${button.text} ${button.href}`).join(" ");
  const forms = sanitized.forms.map((form) => `${form.nearbyText} ${form.action} ${form.fields.map((field) => `${field.type} ${field.name} ${field.label}`).join(" ")}`).join(" ");
  const elements = sanitized.elements.map((element) => `${element.text} ${element.className} ${element.id}`).join(" ");
  return `${sanitized.hostname} ${sanitized.title} ${sanitized.text} ${sanitized.footerText} ${links} ${buttons} ${forms} ${elements}`;
}

function isSuspiciousCourierPaymentText(text = "", actionText = "") {
  const source = fold(`${text} ${actionText}`);
  const courier = /\b(inpost|dpd|dhl|orlen paczka|poczta polska|paczkomat|paczka|przesylka|kurier)\b/.test(source);
  if (!courier) return false;
  const explicitScamFlow = /doplat|niedoplat|oplac.{0,35}(pacz|przesyl|kurier|dostaw)|paczka.{0,40}(wstrzymana|zatrzymana|oczekuje)|przesylka.{0,40}(wstrzymana|zatrzymana|oczekuje)/.test(source);
  const sensitiveRequest = /podaj.{0,30}(blik|kod sms|cvv|numer karty|pesel)|wpisz.{0,30}(blik|kod sms|cvv|numer karty|pesel)|kod\s+(blik|sms)|cvv|cvc/.test(source);
  const outsidePlatform = /poza platforma|whatsapp|telegram|link do platnosci|odbierz pieniadze/.test(source);
  return explicitScamFlow || sensitiveRequest || outsidePlatform;
}

function isCommerceUtilityForm(form = {}) {
  const source = fold(`${form.nearbyText || ""} ${form.action || ""} ${formSource(form)}`);
  const allFieldsUtility = (form.fields || []).length > 0 && (form.fields || []).every((field) =>
    /hidden|number|checkbox|radio|search|range|select|quantity|qty|ilosc|product|variant|sku|filter|sort|category|kategoria|promo|coupon|kupon/i.test(`${field.type || ""} ${field.name || ""} ${field.label || ""}`)
  );
  return allFieldsUtility && /cart|koszyk|basket|add|dodaj|produkt|product|filter|filtr|sort|promocj|polecany|bestseller|nowosc|nowo/.test(source);
}

function formSource(form = {}) {
  return `${form.nearbyText || ""} ${form.action || ""} ${(form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" ")}`;
}

function fold(value = "") {
  return String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

function safePath(value = "") {
  try {
    return new URL(value).pathname.toLowerCase();
  } catch {
    return "";
  }
}
