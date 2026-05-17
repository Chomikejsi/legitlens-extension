const TRUSTED_NEVER_SPAM = /Google|Wikipedia|GitHub|YouTube|Twitch|OpenAI|Reddit|Discord|Microsoft|Apple|Allegro|OLX|Vinted|InPost|DPD|DHL|Orlen Paczka|Poczta Polska/i;
const CRITICAL_FLOW = /forms-login-on-impersonation|forms-code-on-suspicious|forms-seed-phrase|forms-password-http|connection-sensitive-form-http|banking-possible-impersonation|typo-brand-impersonation|polish-brand-text-impersonation|polish-scam-small-surcharge|polish-scam-blik-code|polish-scam-bank-data-request|platform-marketplace-outside-payment|platform-allegro-outside-payment|links-shortener-detected|links-external-checkout-unknown|browser-crypto-wallet-trap/i;

export function shouldAutoOpenRiskAlert({ scoring, allSignals = [], securityContext = {}, hostname = "", sessionSeen = false } = {}) {
  if (sessionSeen) return false;
  const officialPlatform = securityContext.platformContext?.officialPlatform || "";
  const criticalSignals = allSignals.filter((item) => CRITICAL_FLOW.test(item.id) && (item.severity === "critical" || item.type === "danger"));
  const ids = allSignals.map((item) => item.id).join(" ");
  const hasSensitiveCombo = hasCriticalCombination(criticalSignals, allSignals);
  const hiddenPaymentLink = /links-shortener-detected/.test(ids) && /links-external-checkout-unknown/.test(ids);
  const insecureSensitiveForm = /connection-sensitive-form-http/.test(ids) && /forms-password-http|forms-login/.test(ids);
  const trusted = TRUSTED_NEVER_SPAM.test(officialPlatform);

  if (trusted && !hasSensitiveCombo) return false;
  if ((scoring?.score ?? 100) > 30 && !hasSensitiveCombo) return false;
  return hasSensitiveCombo && (criticalSignals.length >= 2 || hiddenPaymentLink || insecureSensitiveForm);
}

export function autoOpenReason(allSignals = []) {
  const signals = allSignals.filter((item) => CRITICAL_FLOW.test(item.id)).slice(0, 3);
  if (!signals.length) return "Wykryto kilka mocnych sygnałów ryzyka.";
  return signals.map((item) => item.title).join(", ");
}

function hasCriticalCombination(criticalSignals, allSignals) {
  const ids = allSignals.map((item) => item.id).join(" ");
  const domain = /banking-possible-impersonation|typo-brand-impersonation|polish-brand-text-impersonation/.test(ids);
  const form = /forms-login|forms-password|forms-code|forms-card|forms-seed|connection-sensitive-form-http/.test(ids);
  const pressure = /polish-scam|social-pressure|platform-marketplace-outside-payment|platform-allegro-outside-payment/.test(ids);
  const hiddenPaymentLink = /links-shortener-detected/.test(ids) && /links-external-checkout-unknown/.test(ids);
  const insecureSensitiveForm = /connection-sensitive-form-http/.test(ids) && /forms-password-http|forms-login/.test(ids);
  const browser = /browser-crypto-wallet-trap|browser-executable-download/.test(ids);
  return criticalSignals.length >= 3 || (domain && form) || (pressure && form) || (domain && pressure) || hiddenPaymentLink || insecureSensitiveForm || browser;
}
