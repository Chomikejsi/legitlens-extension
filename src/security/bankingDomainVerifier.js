import { signal } from "../core/signal.js";
import { BANKING_REGISTRY, HIGH_RISK_TERMS, SUSPICIOUS_TLDS } from "./registry.js";
import { compactHost, deobfuscateBrandText, isExactOrSubdomain, isOfficialHost, normalizeHost } from "./urlTools.js";
import { t } from "./i18n.js";

export function verifyBankingDomain(snapshot, context = {}) {
  const signals = [];
  const hostname = normalizeHost(snapshot.hostname);
  const text = String(snapshot.text || "").toLowerCase();
  const hostCompact = compactHost(hostname);
  const deobfuscated = deobfuscateBrandText(hostname);
  const bankIntent = detectBankIntent(text, snapshot, context);
  const matchedOfficial = BANKING_REGISTRY.find((bank) => isOfficialHost(hostname, bank.domains));
  const mentionedBank = BANKING_REGISTRY.find((bank) =>
    bank.aliases.some((alias) => hostMentionsBankAlias(hostname, alias, hostCompact, deobfuscated))
  );

  if (matchedOfficial) {
    const exact = matchedOfficial.domains.some((domain) => normalizeHost(domain) === hostname);
    signals.push(signal({
      id: "banking-official-domain",
      category: "domainSecuritySignals",
      type: "positive",
      severity: "high",
      scoreImpact: 18,
      title: t("officialDomain"),
      shortExplanation: exact ? "The host exactly matches an official banking/payment domain." : "The host is a subdomain of an official banking/payment domain.",
      evidence: `${hostname} -> ${matchedOfficial.name}`,
      confidence: exact ? 0.98 : 0.92,
      recommendation: "Still verify HTTPS and avoid clicking login links from messages.",
      whyItMatters: "Official banking domains are the strongest domain trust signal for financial pages.",
      layer: "domainTrust"
    }));
  }

  if (mentionedBank && !matchedOfficial) {
    signals.push(signal({
      id: "banking-possible-impersonation",
      category: "domainSecuritySignals",
      type: "danger",
      severity: "critical",
      scoreImpact: -42,
      title: t("fakeBankDomain"),
      shortExplanation: t("fakeBankDomainExplanation"),
      evidence: `${hostname} contains ${mentionedBank.name}`,
      confidence: 0.88,
      recommendation: t("fakeBankRecommendation"),
      whyItMatters: "Banking impersonation pages are commonly used to steal passwords, SMS codes, BLIK codes and card details.",
      layer: "domainTrust"
    }));
  }

  if (bankIntent && !matchedOfficial) {
    signals.push(signal({
      id: "banking-financial-page-unofficial-domain",
      category: "domainSecuritySignals",
      type: "danger",
      severity: mentionedBank ? "critical" : "high",
      scoreImpact: mentionedBank ? -34 : -18,
      title: "Financial page is not on an official banking domain",
      shortExplanation: "The page looks financial or payment-related, but its domain is not in the official banking/payment allowlist.",
      evidence: hostname,
      confidence: 0.78,
      recommendation: "Do not enter payment, banking or one-time code details unless you opened the service manually and verified the address.",
      whyItMatters: "Financial forms on unknown domains are a high-risk pattern even when HTTPS is present.",
      layer: "domainTrust"
    }));
  }

  const riskyTerms = HIGH_RISK_TERMS.filter((term) => hostname.includes(term));
  if (mentionedBank && !matchedOfficial && riskyTerms.length) {
    signals.push(signal({
      id: "banking-domain-with-security-terms",
      category: "domainSecuritySignals",
      type: "danger",
      severity: "critical",
      scoreImpact: -28,
      title: "Bank name combined with login/security wording",
      shortExplanation: "The domain combines a known financial brand with words often used in phishing domains.",
      evidence: riskyTerms.join(", "),
      confidence: 0.82,
      recommendation: "Open the bank by typing its official address manually.",
      whyItMatters: "Phishing domains often add words like login, secure, verify or update to a brand name.",
      layer: "domainTrust"
    }));
  }

  if (mentionedBank && SUSPICIOUS_TLDS.some((tld) => hostname.endsWith(tld))) {
    signals.push(signal({
      id: "banking-suspicious-tld",
      category: "domainSecuritySignals",
      type: "danger",
      severity: "critical",
      scoreImpact: -24,
      title: "Bank-like domain uses suspicious TLD",
      shortExplanation: "A bank-like domain uses a TLD often seen in low-trust campaigns.",
      evidence: hostname,
      confidence: 0.72,
      recommendation: "Do not use this domain for banking or payment actions.",
      whyItMatters: "Suspicious TLDs do not prove fraud alone, but are severe when paired with a bank name.",
      layer: "domainTrust"
    }));
  }

  for (const form of snapshot.forms || []) {
    if (!isBankLikeForm(form)) continue;
    const actionHost = actionHostname(form.action);
    if (actionHost && matchedOfficial && !matchedOfficial.domains.some((domain) => isExactOrSubdomain(actionHost, domain))) {
      signals.push(signal({
        id: `banking-login-form-action-mismatch-${form.selector || actionHost}`,
        category: "domainSecuritySignals",
        type: "danger",
        severity: "critical",
        scoreImpact: -46,
        title: "Bank login form submits outside official domain",
        shortExplanation: "A banking/login form sends data to a domain that does not match the official banking domain.",
        evidence: form.action,
        selector: form.selector,
        confidence: 0.9,
        recommendation: t("fakeBankRecommendation"),
        whyItMatters: "Credentials can be stolen if a login form posts to an untrusted domain.",
        layer: "formRisk"
      }));
    }
  }

  return {
    signals,
    bankingContext: {
      bankIntent,
      officialBank: matchedOfficial?.name || "",
      suspectedBank: mentionedBank?.name || "",
      isOfficialBankingDomain: Boolean(matchedOfficial),
      possibleBankingImpersonation: Boolean(mentionedBank && !matchedOfficial)
    }
  };
}

function detectBankIntent(text, snapshot, context) {
  const hostPath = `${snapshot.hostname || ""} ${safePath(snapshot.url)}`.toLowerCase();
  const bankHost = /\b(ipko|mbank|pekao|santander|centrum24|millennium|alior|velobank|bnpparibas|citibank|bosbank|nestbank|pkobp)\b/i;
  const paymentHost = /\b(paypal|payu|przelewy24|p24|tpay|stripe)\b/i;
  const bankIdentityTerms = /\b(bankowosc|bankowo\u015b\u0107|bankowy|bankowe|konto bankowe|rachunek bankowy|logowanie do banku|bank internetowy)\b/i;
  const paymentCredentialTerms = /\b(kod sms|kod blik|cvv|cvc|iban|numer karty|karta kredytowa|karta platnicza|card number)\b/i;
  const sensitiveFlow = context.pageType?.type === "login" || context.pageType?.type === "checkout" || Boolean(context.sensitiveCategories?.includes("payment"));
  const paymentStep = isPaymentStep(snapshot.url) || (context.pageType?.type === "checkout" && !isProductDetail(snapshot.url, text));
  if (bankHost.test(hostPath)) return true;
  if (paymentHost.test(hostPath) && sensitiveFlow) return true;
  if ((context.pageType?.type === "login" || paymentStep) && bankIdentityTerms.test(text)) return true;
  if (paymentStep && paymentCredentialTerms.test(text)) return true;
  return (snapshot.forms || []).some((form) => isBankLikeForm(form) && (bankIdentityTerms.test(`${form.nearbyText || ""} ${text}`) || paymentCredentialTerms.test(`${form.nearbyText || ""} ${text}`)));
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

function isBankLikeForm(form) {
  const fields = (form.fields || []).map((field) => `${field.type} ${field.name} ${field.label}`).join(" ");
  return /\b(sms|otp|totp|blik|cvv|cvc|iban|rachunek|przelew|numer[-_ ]?karty|card[-_ ]?number|karta[-_ ]?(kredytowa|platnicza))\b/i.test(`${fields} ${form.nearbyText || ""}`);
}

function actionHostname(action = "") {
  try {
    return new URL(action).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function hostMentionsBankAlias(hostname, alias, hostCompact, deobfuscated) {
  const compactAlias = compactHost(alias);
  if (!compactAlias) return false;

  if (compactAlias.length < 4) {
    return hasShortAliasToken(hostname, compactAlias) || hasShortAliasToken(deobfuscated, compactAlias);
  }

  return hostCompact.includes(compactAlias) || deobfuscated.includes(compactAlias);
}

function hasShortAliasToken(value, alias) {
  const escaped = alias.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(^|[.\\-_0-9])${escaped}([.\\-_0-9]|$)`, "i").test(String(value || ""));
}
