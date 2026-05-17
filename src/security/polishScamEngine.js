import { signal } from "../core/signal.js";
import { BANKING_REGISTRY, PLATFORM_REGISTRY } from "./registry.js";
import { isOfficialHost, normalizeHost } from "./urlTools.js";

const PROTECTED_BRANDS = [
  ...BANKING_REGISTRY.map((brand) => ({ ...brand, kind: "banking" })),
  ...PLATFORM_REGISTRY
    .filter((brand) => /InPost|OLX|Allegro|Vinted|DPD|DHL|Orlen Paczka|Poczta Polska|PayU|Przelewy24|Blik/i.test(brand.name))
    .map((brand) => ({ ...brand, kind: /InPost|DPD|DHL|Orlen|Poczta/i.test(brand.name) ? "courier" : "platform" }))
];

export function analyzePolishScamSignals(snapshot, securityContext = {}) {
  const signals = [];
  const hostname = normalizeHost(snapshot.hostname || "");
  const source = buildSource(snapshot);
  const folded = fold(source);
  const forms = snapshot.forms || [];
  const actionSource = fold(buildActionSource(snapshot));
  const sensitiveForm = forms.some((form) => isActualSensitiveForm(form));
  const officialProtectedBrand = PROTECTED_BRANDS.find((brand) => isOfficialHost(hostname, brand.domains));
  const mentionedBrands = findMentionedUnofficialBrands(folded, hostname);
  const informationalContext = isClearlyInformational(snapshot);
  const highRiskAction = hasHighRiskPaymentOrLoginAction(actionSource);
  const domainBrandSuspicion = mentionedBrands.some((brand) => hostSuggestsBrand(hostname, snapshot.url || "", brand)) || securityContext.possibleBrandImpersonation;
  const explicitCodeRequest =
    BLIK_PATTERN.test(folded) &&
    (sensitiveForm || highRiskAction || /podaj|wpisz|potwierdz|autoryzuj|wyslij|wyplac|odbior pieniedzy|poza platforma/.test(folded));
  const explicitBankDataRequest =
    BANK_DATA_PATTERN.test(folded) &&
    (sensitiveForm || highRiskAction || /podaj|wpisz|uzupelnij|formularz|zweryfikuj|potwierdz|autoryzuj/.test(folded));
  const highRiskBrandContext = domainBrandSuspicion || (mentionedBrands.length > 0 && (highRiskAction || explicitCodeRequest || explicitBankDataRequest));
  const courierContext =
    domainBrandSuspicion ||
    (mentionedBrands.some((brand) => brand.kind === "courier") && (sensitiveForm || highRiskAction || SMALL_SURCHARGE_PATTERN.test(folded))) ||
    /doplat|oplac.{0,35}(pacz|przesyl|kurier|dostaw)|paczka.{0,40}(wstrzymana|zatrzymana)|kurier.{0,40}(oplata|platnosc|czeka)/.test(folded);
  const paymentOrLoginContext =
    sensitiveForm ||
    highRiskAction ||
    (!informationalContext && (securityContext.sensitiveCategories || []).some((item) => /login|payment|banking|financial/.test(item))) ||
    /podaj.{0,30}(haslo|login|pesel|karte|cvv|blik|kod sms)|wpisz.{0,30}(haslo|login|pesel|karte|cvv|blik|kod sms)|zaplac|oplac|finalizuj/.test(folded);

  if (SMALL_SURCHARGE_PATTERN.test(folded)) {
    const critical = (highRiskBrandContext || courierContext) && paymentOrLoginContext;
    signals.push(signal({
      id: "polish-scam-small-surcharge",
      category: "polishScamSignals",
      type: "danger",
      severity: critical ? "critical" : "high",
      scoreImpact: critical ? -34 : -22,
      title: "Suspicious small surcharge request",
      shortExplanation: "The page uses a Polish scam pattern: a small extra fee for parcel, account or delivery action.",
      evidence: findEvidence(source, SMALL_SURCHARGE_PATTERN) || "small surcharge wording",
      selector: firstMatchingElement(snapshot, SMALL_SURCHARGE_PATTERN),
      confidence: critical ? 0.9 : 0.78,
      recommendation: "Do not pay small surcharge links from messages. Open the courier, bank or marketplace manually.",
      whyItMatters: "Polish phishing campaigns often use tiny fake delivery fees to steal card or banking data.",
      layer: "contentRisk"
    }));
  }

  const suspiciousCourierFlow =
    PARCEL_PHISHING_PATTERN.test(folded) &&
    (courierContext || highRiskBrandContext) &&
    (SMALL_SURCHARGE_PATTERN.test(folded) || explicitCodeRequest || explicitBankDataRequest || sensitiveForm || domainBrandSuspicion || highRiskAction);

  if (suspiciousCourierFlow && (!isOfficialCourierBrand(officialProtectedBrand) || paymentOrLoginContext || SMALL_SURCHARGE_PATTERN.test(folded))) {
    signals.push(signal({
      id: "polish-scam-parcel-phishing",
      category: "polishScamSignals",
      type: "danger",
      severity: paymentOrLoginContext ? "critical" : "high",
      scoreImpact: paymentOrLoginContext ? -30 : -18,
      title: "Parcel phishing wording detected",
      shortExplanation: "The page mentions parcel pickup, courier holds or delivery verification in a way common in Polish phishing.",
      evidence: findEvidence(source, PARCEL_PHISHING_PATTERN) || "parcel/courier wording",
      selector: firstMatchingElement(snapshot, PARCEL_PHISHING_PATTERN),
      confidence: 0.82,
      recommendation: "Track parcels only from the official courier app or by typing the courier domain manually.",
      whyItMatters: "Fake parcel pages often collect card, BLIK, SMS or address data under delivery pressure.",
      layer: "contentRisk"
    }));
  }

  if (ACCOUNT_BLOCK_PATTERN.test(folded) && (paymentOrLoginContext || highRiskBrandContext || domainBrandSuspicion)) {
    signals.push(signal({
      id: "polish-scam-account-block",
      category: "polishScamSignals",
      type: "danger",
      severity: paymentOrLoginContext || highRiskBrandContext ? "critical" : "high",
      scoreImpact: paymentOrLoginContext || highRiskBrandContext ? -30 : -16,
      title: "Account blocking pressure detected",
      shortExplanation: "The page pressures the user to verify an account or avoid account blocking.",
      evidence: findEvidence(source, ACCOUNT_BLOCK_PATTERN) || "account blocking wording",
      selector: firstMatchingElement(snapshot, ACCOUNT_BLOCK_PATTERN),
      confidence: 0.8,
      recommendation: "Do not log in from this page. Open the service manually and check notifications inside the account.",
      whyItMatters: "Account blocking messages are a common phishing trigger for rushed logins.",
      layer: "contentRisk"
    }));
  }

  if (explicitCodeRequest && !isBenignInformationalMention(snapshot, folded)) {
    const officialPayment = securityContext.bankingContext?.isOfficialBankingDomain || /blik\.com$|payu\.pl$|przelewy24\.pl$|p24\.pl$|tpay\.com$/i.test(hostname);
    signals.push(signal({
      id: "polish-scam-blik-code",
      category: "polishScamSignals",
      type: "danger",
      severity: officialPayment ? "high" : "critical",
      scoreImpact: officialPayment ? -16 : -36,
      title: "BLIK or SMS code request detected",
      shortExplanation: "The page asks for a BLIK or SMS code, which is sensitive and often abused in Polish scams.",
      evidence: findEvidence(source, BLIK_PATTERN) || "BLIK/SMS code wording",
      selector: firstMatchingElement(snapshot, BLIK_PATTERN),
      confidence: officialPayment ? 0.72 : 0.9,
      recommendation: "Never give BLIK or SMS codes outside a verified payment flow that you opened yourself.",
      whyItMatters: "BLIK and SMS codes can authorize payments or account access immediately.",
      layer: "formRisk"
    }));
  }

  if (PRIZE_PATTERN.test(folded) && !isOfficialPromotionContext(hostname)) {
    signals.push(signal({
      id: "polish-scam-prize-bait",
      category: "polishScamSignals",
      type: "warning",
      severity: highRiskBrandContext ? "high" : "medium",
      scoreImpact: highRiskBrandContext ? -18 : -9,
      title: "Prize or giveaway bait detected",
      shortExplanation: "The page uses reward/giveaway wording commonly seen in social-engineering campaigns.",
      evidence: findEvidence(source, PRIZE_PATTERN) || "prize/giveaway wording",
      selector: firstMatchingElement(snapshot, PRIZE_PATTERN),
      confidence: 0.66,
      recommendation: "Verify promotions from the brand's official app or website before entering data.",
      whyItMatters: "Fake rewards are often used to collect card details, logins or delivery fees.",
      layer: "contentRisk"
    }));
  }

  if (explicitBankDataRequest && !securityContext.bankingContext?.isOfficialBankingDomain && !isBenignInformationalMention(snapshot, folded)) {
    signals.push(signal({
      id: "polish-scam-bank-data-request",
      category: "polishScamSignals",
      type: "danger",
      severity: highRiskBrandContext || sensitiveForm ? "critical" : "high",
      scoreImpact: highRiskBrandContext || sensitiveForm ? -34 : -20,
      title: "Sensitive Polish identity or payment data requested",
      shortExplanation: "The page mentions PESEL, card, CVV, SMS code or banking data outside a clearly trusted context.",
      evidence: findEvidence(source, BANK_DATA_PATTERN) || "sensitive data wording",
      selector: firstMatchingElement(snapshot, BANK_DATA_PATTERN),
      confidence: 0.82,
      recommendation: "Do not submit PESEL, card, CVV, SMS/BLIK or banking details until the operator is verified.",
      whyItMatters: "These data points can enable payment fraud, identity theft or account takeover.",
      layer: "formRisk"
    }));
  }

  for (const brand of mentionedBrands.slice(0, 2)) {
    if (!isHighRiskBrandIntent(folded, brand, {
      sensitiveForm,
      paymentOrLoginContext,
      highRiskAction,
      domainBrandSuspicion,
      explicitCodeRequest,
      explicitBankDataRequest,
      informationalContext
    })) continue;
    const critical = paymentOrLoginContext && /banking|bank|platform|courier/.test(brand.kind || "");
    signals.push(signal({
      id: `polish-brand-text-impersonation-${slug(brand.name)}`,
      category: "polishScamSignals",
      type: "danger",
      severity: critical ? "critical" : "high",
      scoreImpact: critical ? -32 : -18,
      title: "Protected Polish brand mentioned on unofficial domain",
      shortExplanation: "The page text uses a protected Polish brand, but the current domain is not official for that brand.",
      evidence: `${snapshot.hostname || ""} mentions ${brand.name}`,
      confidence: critical ? 0.86 : 0.7,
      recommendation: "Open the service from the official domain or app before logging in, paying or sharing data.",
      whyItMatters: "Brand text plus payment, courier or login language on an unofficial domain is a strong phishing pattern.",
      layer: "domainTrust"
    }));
  }

  return signals;
}

const SMALL_SURCHARGE_PATTERN = /doplat[ay]?\s*(?:\d+[,.]\d{2}|\d+\s*zl)|niedoplat|brakuje.{0,40}oplat|oplac.{0,35}(pacz|przesyl|kurier|dostaw)|kurier.{0,45}oplat/;
const PARCEL_PHISHING_PATTERN = /odbierz.{0,30}pacz|paczka.{0,40}(czeka|wstrzymana|zatrzymana|oczekuje)|przesylka.{0,40}(czeka|wstrzymana|zatrzymana|oczekuje)|kurier.{0,40}(czeka|wstrzymal|wstrzymuje)|etykieta.{0,25}pacz|adres.{0,25}dostaw/;
const ACCOUNT_BLOCK_PATTERN = /konto.{0,45}(zablokowane|zostanie zablokowane|wygasa|zawieszone)|potwierdz.{0,25}konto|zweryfikuj.{0,25}konto|aktualizuj.{0,25}dane|weryfikacja.{0,25}konta/;
const BLIK_PATTERN = /\b(?:kod\s+(?:blik|sms|jednorazowy|autoryzacyjny)|(?:blik|sms).{0,35}(?:kod|potwierdz|potwierdzenie|podaj|wpisz|wyslij|autoryzuj)|potwierdz.{0,25}(?:blik|sms))\b/;
const PRIZE_PATTERN = /wygrales|wygrałeś|odbierz.{0,30}nagrod|zostales wybrany|zostałeś wybrany|darmowy.{0,18}(iphone|telefon|bon)|bon.{0,30}(lidl|biedronka|allegro|kaufland)/;
const BANK_DATA_PATTERN = /\b(?:pesel|numer\s+(?:karty|rachunku|dowodu)|dane\s+(?:karty|bankowe)|cvv|cvc|kod\s+(?:sms|blik|jednorazowy|autoryzacyjny)|login\s+bankowy|haslo\s+bankowe|iban)\b/;

function buildSource(snapshot) {
  const links = (snapshot.links || []).map((link) => `${link.text || ""} ${link.href || ""}`).join(" ");
  const buttons = (snapshot.buttons || []).map((button) => `${button.text || ""} ${button.href || ""}`).join(" ");
  const forms = (snapshot.forms || [])
    .map((form) => `${form.nearbyText || ""} ${form.action || ""} ${(form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" ")}`)
    .join(" ");
  return `${snapshot.hostname || ""} ${snapshot.title || ""} ${snapshot.text || ""} ${snapshot.footerText || ""} ${links} ${buttons} ${forms}`;
}

function buildActionSource(snapshot) {
  const links = (snapshot.links || []).map((link) => `${link.text || ""} ${link.href || ""}`).join(" ");
  const buttons = (snapshot.buttons || []).map((button) => `${button.text || ""} ${button.href || ""}`).join(" ");
  const forms = (snapshot.forms || [])
    .map((form) => `${form.nearbyText || ""} ${form.action || ""} ${(form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""} ${field.placeholder || ""}`).join(" ")}`)
    .join(" ");
  return `${links} ${buttons} ${forms}`;
}

function findMentionedUnofficialBrands(foldedText, hostname) {
  return PROTECTED_BRANDS.filter((brand) => {
    if (isOfficialHost(hostname, brand.domains)) return false;
    return brand.aliases.some((alias) => {
      const foldedAlias = fold(alias).replace(/[^a-z0-9]/g, "");
      if (foldedAlias.length < 3) return false;
      if (foldedAlias.length <= 5) return new RegExp(`(^|[^a-z0-9])${escapeRegex(foldedAlias)}([^a-z0-9]|$)`).test(foldedText);
      return new RegExp(`(^|[^a-z0-9])${escapeRegex(foldedAlias)}([^a-z0-9]|$)`).test(foldedText) || foldedText.includes(fold(alias));
    });
  });
}

function isOfficialCourierBrand(brand) {
  return /InPost|DPD|DHL|Orlen Paczka|Poczta Polska/i.test(brand?.name || "");
}

function isActualSensitiveForm(form) {
  const source = fold(`${form.nearbyText || ""} ${form.action || ""} ${(form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""} ${field.placeholder || ""}`).join(" ")}`);
  const harmlessUtility = /search|szukaj|filter|filtr|sort|newsletter|quantity|ilosc|do koszyka|koszyk|wariant|product|produkt/.test(source);
  const trulySensitive = sensitiveFieldSource(form);
  const loginOrPaymentAction = /password|haslo|login|zaloguj|checkout|platnosc|payment|billing|finalizuj|numer karty|cvv|cvc|blik|kod sms|pesel|iban/.test(source);

  if (harmlessUtility && !trulySensitive && !loginOrPaymentAction) return false;
  return Boolean(trulySensitive || (form.isSensitive && loginOrPaymentAction));
}

function sensitiveFieldSource(form) {
  const source = fold(`${form.nearbyText || ""} ${(form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""} ${field.placeholder || ""}`).join(" ")}`);
  return /\b(password|haslo|pesel|card|numer karty|cvv|cvc|iban|blik|kod sms|login klienta|dowod|nr dowodu|two factor|2fa)\b/.test(source);
}

function isHighRiskBrandIntent(text, brand, context = {}) {
  if (context.informationalContext && !context.sensitiveForm && !context.highRiskAction && !context.domainBrandSuspicion) return false;
  if (context.domainBrandSuspicion || context.explicitCodeRequest || context.explicitBankDataRequest) return true;

  const suspiciousPayment = /doplat|niedoplat|oplac.{0,35}(pacz|przesyl|kurier|dostaw)|podaj.{0,30}(blik|kod sms|cvv|numer karty|pesel)|wpisz.{0,30}(blik|kod sms|cvv|numer karty|pesel)|poza platforma|whatsapp|telegram/.test(text);
  if (/^Blik$/i.test(brand.name)) return context.sensitiveForm && BLIK_PATTERN.test(text);
  if (/PayU|Przelewy24|PayPal|Tpay/i.test(brand.name)) return context.domainBrandSuspicion || context.explicitCodeRequest || context.explicitBankDataRequest || suspiciousPayment;
  if (brand.kind === "courier") return suspiciousPayment;
  if (brand.kind === "banking") return context.domainBrandSuspicion || context.explicitCodeRequest || context.explicitBankDataRequest || (context.sensitiveForm && /kod sms|blik|weryfikuj.{0,25}konto|potwierdz.{0,25}konto/.test(text));
  return context.domainBrandSuspicion || context.explicitCodeRequest || context.explicitBankDataRequest || suspiciousPayment;
}

function hasHighRiskPaymentOrLoginAction(actionText = "") {
  const action = fold(actionText);
  const sensitiveData = /(haslo|password|pesel|cvv|cvc|numer karty|kod sms|kod blik|iban|login bankowy|dane bankowe)/.test(action);
  const requestVerb = /(podaj|wpisz|potwierdz|zweryfikuj|autoryzuj|wyslij|zaplac|oplac|finalizuj|przelew|odbierz pieniadze|wyplac)/.test(action);
  const riskyPath = /\/(login|logowanie|checkout|payment|platnosc|billing|verify|weryfikacja|auth)\b/.test(action);
  return (sensitiveData && requestVerb) || (riskyPath && sensitiveData);
}

function hostSuggestsBrand(hostname = "", url = "", brand) {
  const aliases = (brand.aliases || []).map((alias) => fold(alias).replace(/[^a-z0-9]/g, "")).filter((alias) => alias.length >= 3);
  const host = fold(hostname).replace(/[^a-z0-9.]/g, "");
  const path = fold(safePath(url));
  const highRiskWords = /(login|logowanie|secure|verify|weryfik|auth|konto|account|doplat|platnosc|payment|odbior|paczka|pomoc|support|promo)/;

  return aliases.some((alias) => {
    const inHost = host.replace(/\./g, "").includes(alias);
    const inPath = path.replace(/[^a-z0-9]/g, "").includes(alias);
    return (inHost || inPath) && highRiskWords.test(`${host} ${path}`);
  });
}

function isClearlyInformational(snapshot = {}) {
  const host = fold(snapshot.hostname || "");
  const source = fold(`${snapshot.url || ""} ${snapshot.title || ""} ${snapshot.text || ""}`);
  if (/wikipedia|wikimedia|gov\.pl|google\.[a-z.]+|youtube\.com|twitch\.tv|github\.com|reddit\.com|niebezpiecznik|sekurak|zaufanatrzeciastrona/.test(host)) return true;
  return /encyklopedia|spis tresci|edytuj kod zrodlowy|artykul|aktualnosci|newsroom|blog|forum|poradnik|recenzje|dokumentacja/.test(source);
}

function isBenignInformationalMention(snapshot = {}, foldedText = "") {
  if (!isClearlyInformational(snapshot)) return false;
  const actions = fold(buildActionSource(snapshot));
  const actualForms = (snapshot.forms || []).some((form) => isActualSensitiveForm(form));
  return !actualForms && !hasHighRiskPaymentOrLoginAction(actions) && !/doplat|niedoplat|oplac.{0,35}(pacz|przesyl|kurier)|podaj.{0,30}(blik|cvv|pesel|kod sms)/.test(foldedText);
}

function isOfficialPromotionContext(hostname) {
  return /allegro\.pl|olx\.pl|vinted\.pl|youtube\.com|twitch\.tv|google\.com|facebook\.com|instagram\.com/i.test(hostname);
}

function firstMatchingElement(snapshot, pattern) {
  const element = (snapshot.elements || []).find((item) => pattern.test(fold(item.text || "")));
  if (element?.selector) return element.selector;
  const paragraph = (snapshot.paragraphs || []).find((item) => pattern.test(fold(item.text || "")));
  return paragraph?.selector || "";
}

function findEvidence(source, pattern) {
  const pieces = String(source || "").split(/[.!?\n\r]+/).map((item) => item.trim()).filter(Boolean);
  const found = pieces.find((piece) => pattern.test(fold(piece)));
  return (found || "").slice(0, 180);
}

function slug(value = "") {
  return fold(value).replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

function fold(value = "") {
  return String(value)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

function escapeRegex(value = "") {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function safePath(value = "") {
  try {
    return new URL(value).pathname;
  } catch {
    return "";
  }
}
