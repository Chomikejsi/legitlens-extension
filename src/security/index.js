import { verifyBankingDomain } from "./bankingDomainVerifier.js";
import { detectTyposquatting } from "./typosquattingDetector.js";
import { analyzeTransportSecurity } from "./transportSecurityAnalyzer.js";
import { analyzeSensitiveForms } from "./sensitiveFormAnalyzer.js";
import { analyzeLinkRisks } from "./linkRiskAnalyzer.js";
import { analyzePlatformRules } from "./platformRules.js";
import { analyzeDomainIntelligence } from "./domainIntelligenceAnalyzer.js";
import { analyzePolishScamSignals } from "./polishScamEngine.js";
import { analyzeDomainReputation } from "./domainReputationEngine.js";
import { analyzeEmotionalPressure } from "./emotionalPressureEngine.js";
import { analyzeVisualTrust } from "./visualTrustEngine.js";
import { analyzeBrowserSecurity } from "./browserSecurityEngine.js";

export function runSecurityAnalyzers(snapshot, pageType) {
  const sensitiveCategories = detectSensitiveCategories(snapshot, pageType);
  const banking = verifyBankingDomain(snapshot, { pageType, sensitiveCategories });
  const platform = analyzePlatformRules(snapshot, { pageType, sensitiveCategories, bankingContext: banking.bankingContext });
  const baseContext = {
    pageType,
    sensitiveCategories,
    bankingContext: banking.bankingContext,
    officialPlatform: platform.platformContext.officialPlatform,
    possibleBrandImpersonation: banking.bankingContext.possibleBankingImpersonation
  };
  const typoSignals = detectTyposquatting(snapshot, baseContext);
  const context = {
    ...baseContext,
    possibleBrandImpersonation: baseContext.possibleBrandImpersonation || typoSignals.some((item) => item.id.startsWith("typo-brand-impersonation"))
  };

  return {
    securityContext: {
      ...context,
      platformContext: platform.platformContext
    },
    domainSecuritySignals: [...banking.signals, ...typoSignals, ...analyzeDomainIntelligence(snapshot, { ...context, platformContext: platform.platformContext })],
    connectionSecuritySignals: analyzeTransportSecurity(snapshot, context),
    sensitiveFormSecuritySignals: analyzeSensitiveForms(snapshot, context),
    linkRiskSignals: analyzeLinkRisks(snapshot, context),
    platformSignals: platform.signals,
    polishScamSignals: analyzePolishScamSignals(snapshot, { ...context, platformContext: platform.platformContext }),
    reputationSignals: analyzeDomainReputation(snapshot, { ...context, platformContext: platform.platformContext }),
    socialEngineeringSignals: analyzeEmotionalPressure(snapshot, { ...context, platformContext: platform.platformContext }),
    visualTrustSignals: analyzeVisualTrust(snapshot, { ...context, platformContext: platform.platformContext }),
    browserSecuritySignals: analyzeBrowserSecurity(snapshot, { ...context, platformContext: platform.platformContext })
  };
}

function detectSensitiveCategories(snapshot, pageType) {
  const text = String(snapshot.text || "").toLowerCase();
  const forms = snapshot.forms || [];
  const linksText = (snapshot.links || []).map((link) => `${link.text} ${link.href}`).join(" ").toLowerCase();
  const combined = `${text} ${linksText}`;
  const categories = new Set();
  const loginLike = pageType?.type === "login" || forms.some((form) => hasFieldMatch(form, /\b(password|passwd|haslo|login)\b/i));
  const paymentForm = forms.some((form) => isPaymentForm(form));
  const checkoutFlow = hasCheckoutFlow(snapshot, pageType, combined, paymentForm);

  if (loginLike) categories.add("login");
  if (checkoutFlow) categories.add("payment");
  if (hasBankingIntent(snapshot, combined, forms, pageType, checkoutFlow)) {
    categories.add("banking");
    categories.add("financial");
  }
  if (/crypto|wallet|seed phrase|private key|recovery phrase|bitcoin|ethereum/.test(text)) categories.add("crypto");
  if (/health|medical|lekarz|medycz|pacjent|pesel|recepta/.test(text)) {
    categories.add("health");
    categories.add("medical");
  }
  if (/gov|urzad|podatk|zus|obywatel|passport|dowod osobisty/.test(text)) categories.add("government");
  if (/(?:\.exe|\.msi|\.apk|\.bat|\.cmd|\.scr|\bdownload\b|\bpobierz\b)/i.test(combined)) categories.add("download");
  return [...categories];
}

function hasBankingIntent(snapshot, text, forms, pageType, checkoutFlow) {
  const hostPath = `${snapshot.hostname || ""} ${safePath(snapshot.url)}`.toLowerCase();
  const sensitiveForm = forms.some((form) => isBankLikeForm(form) || hasFieldMatch(form, /\b(password|passwd|haslo)\b/i));
  const bankInHost = /\b(ipko|mbank|pekao|santander|centrum24|millennium|alior|velobank|bnpparibas|citibank|bosbank|nestbank|pkobp)\b/.test(hostPath);
  const bankIdentityText = /\b(bankowosc|bankowo\u015b\u0107|bankowy|bankowe|konto bankowe|rachunek bankowy|logowanie do banku|bank internetowy)\b/.test(text);
  const paymentCredentialText = /\b(kod sms|kod blik|cvv|cvc|iban|numer karty|card number|karta kredytowa|karta platnicza)\b/.test(text);
  const paymentOperatorInHost = /\b(paypal|payu|przelewy24|p24|tpay|stripe)\b/.test(hostPath);
  const paymentStep = isPaymentStep(snapshot.url) || (pageType?.type === "checkout" && !isProductDetail(snapshot.url, text));

  if (bankInHost) return true;
  if (paymentOperatorInHost && (pageType?.type === "login" || pageType?.type === "checkout" || checkoutFlow)) return true;
  if ((pageType?.type === "login" || paymentStep) && bankIdentityText) return true;
  if ((sensitiveForm || paymentStep) && paymentCredentialText) return true;
  if (sensitiveForm && bankIdentityText) return true;
  return forms.some((form) => {
    const source = `${form.nearbyText || ""} ${(form.fields || []).map((field) => `${field.type} ${field.name} ${field.label}`).join(" ")}`.toLowerCase();
    return /\b(blik|kod sms|cvv|cvc|iban|rachunek|przelew|numer karty|card number|karta kredytowa|karta platnicza)\b/.test(source);
  });
}

function hasCheckoutFlow(snapshot, pageType, text, paymentForm) {
  if (pageType?.type === "checkout" || paymentForm) return true;
  const strongCheckoutWords = /\b(checkout|payment|billing|pay now|place order|continue to checkout|zaplac teraz|zap\u0142a\u0107 teraz|finalizuj zamowienie|finalizuj zam\u00f3wienie|przejdz do platnosci|przejd\u017a do p\u0142atno\u015bci|blik|cvv|cvc|card number|numer karty)\b/i;
  const checkoutPath = /\/(?:checkout|payment|billing|pay|platnosc|p\u0142atno\u015b\u0107)(?:\/|$|\?)/i;
  const paymentProviders = /\b(payu|paypal|przelewy24|p24|tpay|stripe|adyen|klarna|paynow)\b/i;
  const links = (snapshot.links || []).map((link) => `${link.text || ""} ${link.href || ""}`).join(" ");
  const buttons = (snapshot.buttons || []).map((button) => `${button.text || ""} ${button.href || ""}`).join(" ");
  const actions = `${links} ${buttons}`;
  return checkoutPath.test(actions) || strongCheckoutWords.test(actions) || (paymentProviders.test(text) && /checkout|payment|platn|zaplac|zap\u0142a\u0107|pay now/i.test(actions));
}

function isPaymentForm(form) {
  return hasFieldOnlyMatch(form, /\b(card|cc|credit|cvv|cvc|expiry|iban|blik|sms|otp|totp|one[-_ ]?time|kod[-_ ]?(sms|blik)|security[-_ ]?code)\b/i);
}

function isBankLikeForm(form) {
  const fields = fieldSource(form);
  const local = `${fields} ${form.nearbyText || ""}`;
  return /\b(blik|sms|otp|totp|cvv|cvc|iban|rachunek|przelew|numer[-_ ]?karty|card[-_ ]?number|karta[-_ ]?(kredytowa|platnicza))\b/i.test(local);
}

function hasFieldMatch(form, pattern) {
  const source = `${form.nearbyText || ""} ${fieldSource(form)}`;
  return pattern.test(source);
}

function hasFieldOnlyMatch(form, pattern) {
  return pattern.test(fieldSource(form));
}

function fieldSource(form) {
  return (form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" ");
}

function safePath(value = "") {
  try {
    return new URL(value).pathname;
  } catch {
    return "";
  }
}

function isPaymentStep(value = "") {
  const path = safePath(value);
  return /\/(?:checkout|payment|platnosc|p\u0142atno\u015b\u0107|pay|billing)(?:\/|$)/i.test(path);
}

function isProductDetail(value = "", text = "") {
  return /\/products?\//i.test(safePath(value)) || /dodaj do koszyka|add to cart|wariant|variant|sku|opis produktu/i.test(text);
}
