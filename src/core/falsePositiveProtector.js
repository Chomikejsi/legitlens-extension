import { signal, uniqueById } from "./signal.js";
import { isInformationalContext } from "./aiContextEngine.js";

const SAFE_OFFICIAL_PLATFORMS = /Google|Wikipedia|GitHub|YouTube|Twitch|OpenAI|Reddit|Discord|Microsoft|Apple|Kaufland|Castorama|Leroy Merlin|OBI|Lidl|Biedronka|Carrefour|AliExpress|Amazon|Allegro|OLX|Vinted|InPost|DPD|DHL|Orlen Paczka|Poczta Polska/i;
const KEYWORD_ONLY_RISKS = /polish-brand-text-impersonation|banking-financial-page-unofficial-domain|ai-context-courier-payment-mismatch|forms-financial-no-legal-context|content-heavy-caps|content-many-exclamations|content-language-mix|content-claims-without-proof|reviews-repeated-text|links-text-domain-mismatch|technical-many-external-links/i;
const SOFT_COMMERCE_RISKS = /ecommerce-product-info-thin|ecommerce-price-missing|company-email-missing|company-phone-missing|company-address-missing|company-tax-id-missing|company-footer-details-missing|company-customer-disclosure-weak|forms-no-privacy-nearby/i;
const HARD_DOMAIN_RISKS = /banking-possible-impersonation|typo-brand-impersonation|typo-punycode-domain|forms-login-on-impersonation|forms-code-on-suspicious|forms-seed-phrase|forms-password-http|connection-sensitive-form-http/i;
const HARD_FLOW_RISKS = /platform-marketplace-outside-payment|platform-allegro-outside-payment|polish-scam-small-surcharge|polish-scam-blik-code|polish-scam-bank-data-request|polish-scam-account-block|polish-scam-parcel-phishing/i;

export function protectFalsePositives(analyzerResult, snapshot = {}) {
  const profile = buildFalsePositiveProfile(analyzerResult, snapshot);
  const protectedResult = { ...analyzerResult };

  for (const [key, value] of Object.entries(analyzerResult)) {
    if (!Array.isArray(value)) continue;
    protectedResult[key] = uniqueById(value.filter((item) => !shouldSuppressSignal(item, profile)));
  }

  protectedResult.falsePositiveSignals = buildProtectorSignals(profile);
  protectedResult.falsePositiveProfile = profile;
  return protectedResult;
}

export function buildFalsePositiveProfile(analyzerResult, snapshot = {}) {
  const allSignals = Object.values(analyzerResult)
    .filter(Array.isArray)
    .flat();
  const pageKind = analyzerResult.pageType?.type || "generic";
  const contextType = analyzerResult.aiContext?.type || pageKind;
  const officialPlatform = analyzerResult.securityContext?.platformContext?.officialPlatform || "";
  const trustedDonationFlow = isTrustedOfficialDonationFlow(snapshot, analyzerResult, allSignals);
  const sensitiveFlow = hasSensitiveFlow(snapshot, analyzerResult, allSignals) && !trustedDonationFlow;
  const hardDomainThreat = allSignals.some((item) => HARD_DOMAIN_RISKS.test(item.id));
  const hardFlowThreat = allSignals.some((item) => HARD_FLOW_RISKS.test(item.id)) && sensitiveFlow;
  const informational =
    isInformationalContext(contextType) ||
    isInformationalContext(pageKind) ||
    looksInformational(snapshot);
  const safeOfficialPlatform =
    Boolean(officialPlatform && SAFE_OFFICIAL_PLATFORMS.test(officialPlatform)) &&
    !sensitiveFlow &&
    !hardDomainThreat;

  return {
    pageKind,
    contextType,
    officialPlatform,
    informational,
    sensitiveFlow,
    hardDomainThreat,
    hardFlowThreat,
    trustedDonationFlow,
    safeInformational: (informational || safeOfficialPlatform) && !sensitiveFlow && !hardDomainThreat && !hardFlowThreat,
    normalEcommerce: pageKind === "ecommerce" && !hardDomainThreat && !hardFlowThreat,
    officialKnown: Boolean(officialPlatform || analyzerResult.securityContext?.bankingContext?.isOfficialBankingDomain)
  };
}

export function hasSensitiveFlow(snapshot = {}, analyzerResult = {}, allSignals = []) {
  const forms = Array.isArray(snapshot.forms) ? snapshot.forms : [];
  const categories = analyzerResult.securityContext?.sensitiveCategories || [];
  const pageKind = analyzerResult.pageType?.type || "";
  const text = fold(`${snapshot.title || ""} ${snapshot.text || ""} ${snapshot.footerText || ""}`);
  const actionText = fold([
    ...(snapshot.links || []).map((item) => `${item.text || ""} ${item.href || ""}`),
    ...(snapshot.buttons || []).map((item) => `${item.text || ""} ${item.href || ""}`),
    ...forms.map((form) => `${form.nearbyText || ""} ${form.action || ""} ${(form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" ")}`)
  ].join(" "));

  const formSensitive = forms.some((form) => {
    const source = fold(`${form.nearbyText || ""} ${form.action || ""} ${(form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" ")}`);
    if (isSearchOrCartForm(source, form)) return false;
    return form.isSensitive || /password|haslo|pesel|cvv|cvc|numer karty|card number|iban|kod sms|kod blik|seed phrase|private key|recovery phrase/.test(source);
  });

  const explicitRisk = allSignals.some((item) =>
    /forms-password|forms-login|forms-payment|forms-card|forms-code|forms-seed|connection-sensitive-form-http|platform-marketplace-outside-payment|platform-allegro-outside-payment/i.test(item.id)
  );
  const blikOrSmsOutsidePlatform = /kod.{0,12}(blik|sms)|blik.{0,30}(kod|podaj|wyslij|potwierdz)/.test(actionText) &&
    /poza|whatsapp|telegram|doplat|oplac|kurier|pacz|platn|zaplac/.test(actionText);
  const paymentFlow = /\/(checkout|payment|platnosc|pay|billing)(\/|$|\?)|zaplac teraz|przejdz do platnosci|finalizuj zamowienie|cvv|cvc|numer karty/.test(actionText);
  const loginFlow = pageKind === "login" || categories.includes("login") || formSensitive || /zaloguj|logowanie|password|haslo/.test(actionText);

  return Boolean(
    formSensitive ||
    explicitRisk ||
    blikOrSmsOutsidePlatform ||
    paymentFlow ||
    loginFlow ||
    pageKind === "checkout" ||
    categories.some((item) => ["banking", "financial", "payment", "crypto", "government"].includes(item)) && !looksInformational(snapshot)
  );
}

function isTrustedOfficialDonationFlow(snapshot = {}, analyzerResult = {}, allSignals = []) {
  const officialPlatform = analyzerResult.securityContext?.platformContext?.officialPlatform || "";
  const host = fold(snapshot.hostname || "");
  const source = fold([
    snapshot.url || "",
    snapshot.title || "",
    snapshot.text || "",
    ...(snapshot.links || []).map((item) => `${item.text || ""} ${item.href || ""}`),
    ...(snapshot.buttons || []).map((item) => `${item.text || ""} ${item.href || ""}`),
    ...(snapshot.forms || []).map((form) => `${form.nearbyText || ""} ${form.action || ""} ${(form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" ")}`)
  ].join(" "));
  const wikipediaOfficial = /Wikipedia/i.test(officialPlatform) || /(^|\.)wikipedia\.org$|(^|\.)wikimedia\.org$/.test(host);
  if (!wikipediaOfficial || !/(darowizn|donate|wplac|wpłać|wesprzyj|fundraiser)/.test(source)) return false;

  const destinations = [
    ...(snapshot.links || []).map((item) => item.href || ""),
    ...(snapshot.buttons || []).map((item) => item.href || ""),
    ...(snapshot.forms || []).map((item) => item.action || "")
  ].filter(Boolean);
  const onlyWikimediaDonationTargets = destinations
    .filter((value) => /donate|fundraiser|payment|platn|wpł|wplac/i.test(value))
    .every((value) => {
      try {
        const hostname = new URL(value).hostname.toLowerCase();
        return hostname === host || hostname.endsWith(".wikipedia.org") || hostname.endsWith(".wikimedia.org");
      } catch {
        return false;
      }
    });
  if (!onlyWikimediaDonationTargets) return false;

  const hardCredentialInForm = (snapshot.forms || []).some((form) => {
    const fields = fold((form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" "));
    return /password|haslo|pesel|cvv|cvc|card[-_\s]?(number|num|no)|cc[-_\s]?(number|num|no)|numer[-_\s]?karty|iban|kod[-_\s]?(sms|blik)|seed[-_\s]?phrase|private[-_\s]?key|recovery[-_\s]?phrase/.test(fields);
  });
  const hardSecuritySignals = allSignals.some((item) => HARD_DOMAIN_RISKS.test(item.id) || HARD_FLOW_RISKS.test(item.id));
  return !hardCredentialInForm && !hardSecuritySignals;
}

function shouldSuppressSignal(item, profile) {
  if (!item?.id) return false;
  if (profile.safeInformational && KEYWORD_ONLY_RISKS.test(item.id)) return true;
  if (profile.safeInformational && /polish-scam-(prize-bait|bank-data-request|blik-code|account-block|parcel-phishing|small-surcharge)/i.test(item.id)) return true;
  if (profile.safeInformational && /ecommerce-(extreme-discounts|urgency-pressure|aggressive-cta|possible-dropshipping|direct-transfer|hype-heavy)/i.test(item.id)) return true;
  if (profile.trustedDonationFlow && /banking-financial-page-unofficial-domain|polish-brand-text-impersonation|polish-scam-|forms-financial-no-legal-context|forms-card-unknown-checkout|ai-context-sensitive-data-mismatch|ai-context-courier-payment-mismatch/i.test(item.id)) return true;
  if (profile.officialKnown && !profile.sensitiveFlow && /polish-brand-text-impersonation|polish-scam-bank-data-request|polish-scam-blik-code/i.test(item.id)) return true;
  if (!profile.sensitiveFlow && /polish-brand-text-impersonation|ai-context-courier-payment-mismatch|banking-financial-page-unofficial-domain/i.test(item.id)) return true;
  if (profile.normalEcommerce && SOFT_COMMERCE_RISKS.test(item.id) && item.severity !== "high" && item.severity !== "critical") return false;
  return false;
}

function buildProtectorSignals(profile) {
  const signals = [];
  if (profile.safeInformational) {
    signals.push(signal({
      id: "false-positive-safe-informational-context",
      category: "falsePositiveSignals",
      type: "positive",
      severity: "medium",
      scoreImpact: profile.officialKnown ? 8 : 10,
      title: "Kontekst strony jest spokojny",
      shortExplanation: "To wygląda na stronę informacyjną albo oficjalną platformę bez wrażliwego formularza.",
      evidence: profile.officialPlatform || profile.contextType,
      confidence: 0.86,
      recommendation: "Traktuj wzmianki o markach jako treść, dopóki strona nie prosi o dane lub płatność.",
      whyItMatters: "Samo słowo BLIK, InPost czy bank w artykule albo rozmowie nie jest dowodem oszustwa.",
      layer: "aiContextTrust"
    }));
  }
  if (profile.officialKnown && !profile.hardFlowThreat) {
    signals.push(signal({
      id: "false-positive-official-domain-context",
      category: "falsePositiveSignals",
      type: "positive",
      severity: "medium",
      scoreImpact: 5,
      title: "Oficjalna domena ma wyższe zaufanie",
      shortExplanation: "Domena pasuje do znanej platformy lub usługi.",
      evidence: profile.officialPlatform || "oficjalna domena",
      confidence: 0.9,
      recommendation: "Nadal sprawdzaj linki użytkowników, pliki do pobrania i nietypowe prośby o płatność.",
      layer: "brandTrust"
    }));
  }
  return signals;
}

function looksInformational(snapshot = {}) {
  const source = fold(`${snapshot.hostname || ""} ${snapshot.url || ""} ${snapshot.title || ""} ${snapshot.text || ""}`);
  return /wikipedia|encyklopedia|wiki|google\.|search\?|wyniki wyszukiwania|news|wiadomosci|artykul|artykuly|blog|forum|poradnik|recenzje|dokumentacja|documentation|docs|developer|youtube|twitch|chatgpt|github|reddit|spidersweb|businessinsider|gry-online|dzienniknaukowy|niebezpiecznik|sekurak|zaufanatrzeciastrona/.test(source);
}

function isSearchOrCartForm(source, form = {}) {
  const fields = Array.isArray(form.fields) ? form.fields : [];
  const allFieldsSearch = fields.length > 0 && fields.every((field) => /search|szukaj|query|q|filter|sort|quantity|qty|ilosc|product-id|variant|id|hidden|number/i.test(`${field.type || ""} ${field.name || ""} ${field.label || ""}`));
  return allFieldsSearch && /search|szukaj|filter|sort|cart|koszyk|quantity|do koszyka|dodaj do koszyka|product/.test(source);
}

function fold(value = "") {
  return String(value)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}
