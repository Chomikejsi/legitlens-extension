import { signal } from "../core/signal.js";
import { t } from "./i18n.js";

const FIELD_PATTERNS = {
  password: /password|passwd|haslo|haslo/i,
  email: /email|e-mail/i,
  phone: /phone|telefon|tel/i,
  name: /name|imie|nazwisko/i,
  address: /address|adres|ulica|street|city|miasto/i,
  pesel: /pesel/i,
  document: /dowod|document|identity|id-number|passport/i,
  card: /\b(card|cc|credit|debit|numer_karty|card-number|cardnumber|karta[-_ ]?(platnicza|kredytowa)|numer[-_ ]?karty)\b/i,
  cvv: /\b(cvv|cvc|security-code)\b/i,
  expiry: /expiry|expiration|valid|waznosc/i,
  iban: /iban|account number|bank account|konto bankowe|rachunek bankowy|numer rachunku/i,
  clientLogin: /\b(login|client_login|customer_login|user_login|login klienta)\b/i,
  smsCode: /sms|2fa|totp|otp|one[-_ ]?time|verification[-_ ]?code|kod[-_ ]?(sms|blik)|security[-_ ]?code/i,
  blik: /blik/i,
  seedPhrase: /seed[-_\s]?phrase|recovery[-_\s]?phrase|mnemonic|private[-_\s]?key|secret[-_\s]?(?:key|phrase)|wallet[-_\s]?recovery|crypto[-_\s]?wallet|fraza[-_\s]?odzyskiwania|klucz[-_\s]?prywatny/i
};

export function analyzeSensitiveForms(snapshot, securityContext = {}) {
  const signals = [];
  const suspiciousDomain = securityContext.bankingContext?.possibleBankingImpersonation || securityContext.possibleBrandImpersonation;
  const sensitiveCategories = securityContext.sensitiveCategories || [];
  const hasPrivacy = /privacy|prywatno|rodo|gdpr|polityka prywatnosci|polityka prywatności/i.test(`${snapshot.text} ${(snapshot.links || []).map((link) => link.text).join(" ")}`);

  for (const form of snapshot.forms || []) {
    const detected = detectFields(form);
    if (!detected.length) continue;

    if (detected.includes("seedPhrase")) {
      signals.push(formSignal(form, "forms-seed-phrase", "danger", "critical", -48, t("sensitiveSeedPhrase"), "The form appears to request a seed phrase, private key or wallet recovery data.", detected.join(", "), "Never enter wallet recovery phrases on websites.", "Recovery phrases give full control over crypto wallets."));
    }

    if ((detected.includes("smsCode") || detected.includes("blik")) && suspiciousDomain) {
      signals.push(formSignal(form, "forms-code-on-suspicious-domain", "danger", "critical", -42, "SMS/BLIK code requested on suspicious domain", "The page asks for a one-time code while the domain looks suspicious.", detected.join(", "), "Do not enter SMS, BLIK or 2FA codes here.", "One-time codes can authorize account access or payments."));
    }

    if ((detected.includes("card") || detected.includes("cvv")) && !isKnownCheckout(form.action)) {
      signals.push(formSignal(form, "forms-card-unknown-checkout", "danger", suspiciousDomain ? "critical" : "high", suspiciousDomain ? -38 : -24, "Card data on unknown checkout", "The form appears to request card data outside a known checkout provider.", form.action || detected.join(", "), "Use trusted payment providers and verify the seller first.", "Unknown card forms can steal payment credentials."));
    }

    if (detected.includes("password") && !form.isHttpsAction) {
      signals.push(formSignal(form, "forms-password-http", "danger", "critical", -36, "Password form is not protected by HTTPS", "A password form appears to submit over an insecure connection.", form.action, "Do not enter a password.", "Passwords sent over HTTP can be intercepted."));
    }

    if (detected.includes("password") && suspiciousDomain) {
      signals.push(formSignal(form, "forms-login-on-impersonation-domain", "danger", "critical", -44, "Login form on possible impersonation domain", "A login form appears on a domain that may imitate a trusted brand.", form.action || snapshot.hostname, "Leave the page and open the service manually.", "Credential theft is the primary goal of impersonation domains."));
    }

    const personalFields = detected.filter((type) => ["email", "phone", "name", "address", "pesel", "document"].includes(type));
    if (personalFields.length >= 2 && !hasPrivacy) {
      const severe = sensitiveCategories.includes("health") || sensitiveCategories.includes("medical");
      signals.push(formSignal(form, "forms-personal-data-no-privacy", "warning", severe ? "high" : "medium", severe ? -18 : -9, "Personal-data form lacks visible privacy policy", "The form collects personal data, but no visible privacy policy was detected.", personalFields.join(", "), "Find the privacy policy before submitting personal data.", "Personal data collection should explain who receives data and why."));
    }

    const financialFields = detected.filter((type) => ["card", "cvv", "expiry", "iban", "smsCode", "blik"].includes(type));
    if (
      sensitiveCategories.includes("financial") &&
      financialFields.length > 0 &&
      !securityContext.bankingContext?.isOfficialBankingDomain &&
      !/regulamin|terms|company|firma|nip|regon/i.test(snapshot.text)
    ) {
      signals.push(formSignal(form, "forms-financial-no-legal-context", "danger", "high", -20, "Financial form lacks legal context", "A financial-looking form appears without clear legal/company information nearby.", financialFields.join(", "), "Do not submit financial data until the operator is verified.", "Financial forms require stronger identity and policy signals."));
    }
  }

  return signals;
}

function detectFields(form) {
  const fields = (form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" ");
  const nearby = String(form.nearbyText || "");
  const source = `${fields} ${nearby}`;
  const detected = Object.entries(FIELD_PATTERNS)
    .filter(([key, regex]) => {
      if (key === "seedPhrase") return regex.test(source);
      return regex.test(fields);
    })
    .map(([key]) => key);

  if (/\b(code|kod)\b/i.test(fields) && /\b(sms|blik|2fa|totp|otp|weryfik|verification|haslo|login|bank|platn|płatn)\b/i.test(source)) {
    detected.push("smsCode");
  }

  return [...new Set(detected)];
}

function formSignal(form, id, type, severity, scoreImpact, title, shortExplanation, evidence, recommendation, whyItMatters) {
  return signal({
    id: `${id}-${form.selector || form.action || "form"}`,
    category: "sensitiveFormSecuritySignals",
    type,
    severity,
    scoreImpact,
    title,
    shortExplanation,
    evidence,
    selector: form.selector,
    confidence: 0.82,
    recommendation,
    whyItMatters,
    layer: "formRisk"
  });
}

function isKnownCheckout(action = "") {
  return /stripe|paypal|payu|przelewy24|p24|tpay|adyen|klarna|paynow|checkout|blik/i.test(action);
}
