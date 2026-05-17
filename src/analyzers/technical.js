import { signal } from "../core/signal.js";
import { rootDomain } from "../security/urlTools.js";

const SUSPICIOUS_TLDS = [".top", ".xyz", ".click", ".work", ".rest", ".shop", ".icu", ".cyou", ".quest"];
const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly"];
const KNOWN_BRANDS = ["paypal", "allegro", "amazon", "apple", "google", "microsoft", "netflix", "facebook", "instagram", "inpost", "dhl"];

export function analyzeTechnicalSignals(snapshot) {
  const signals = [];
  const url = new URL(snapshot.url);
  const currentRoot = rootDomain(url.hostname);

  if (url.protocol === "https:") {
    signals.push(signal({
      id: "technical-https-page",
      category: "technicalSignals",
      type: "positive",
      severity: "medium",
      scoreImpact: 8,
      title: "Page uses HTTPS",
      shortExplanation: "The current page is loaded over an encrypted connection.",
      evidence: snapshot.url,
      confidence: 0.98,
      recommendation: "Still verify company and payment details before trusting the site."
    }));
  } else {
    signals.push(signal({
      id: "technical-http-page",
      category: "technicalSignals",
      type: "danger",
      severity: "critical",
      scoreImpact: -28,
      title: "Page does not use HTTPS",
      shortExplanation: "Sensitive data could be exposed or modified in transit.",
      evidence: snapshot.url,
      confidence: 0.98,
      recommendation: "Do not log in or pay on this page."
    }));
  }

  const insecureSensitiveForms = snapshot.forms.filter((form) => form.isSensitive && !form.isHttpsAction);
  for (const form of insecureSensitiveForms.slice(0, 3)) {
    signals.push(signal({
      id: `technical-insecure-form-${form.selector}`,
      category: "technicalSignals",
      type: "danger",
      severity: "critical",
      scoreImpact: -30,
      title: "Sensitive form is not safely submitted",
      shortExplanation: "A login, checkout or payment form appears to submit outside HTTPS.",
      evidence: form.action || snapshot.url,
      selector: form.selector,
      confidence: 0.9,
      recommendation: "Do not submit passwords, card data or personal identifiers here."
    }));
  }

  const externalIframes = snapshot.iframes.filter((frame) => frame.hostname && frame.hostname !== url.hostname);
  if (externalIframes.length) {
    signals.push(signal({
      id: "technical-external-iframes",
      category: "technicalSignals",
      type: externalIframes.length > 3 ? "warning" : "info",
      severity: externalIframes.length > 3 ? "medium" : "low",
      scoreImpact: externalIframes.length > 3 ? -6 : 0,
      title: "External iframes detected",
      shortExplanation: "Parts of the page are embedded from other domains.",
      evidence: externalIframes.map((frame) => frame.hostname).slice(0, 4).join(", "),
      selector: externalIframes[0]?.selector,
      confidence: 0.82,
      recommendation: "Check whether embedded checkout, payment or login frames belong to trusted providers."
    }));
  }

  const checkoutLinks = snapshot.links.filter((link) => /checkout|payment|pay|koszyk|cart|zamow|order|platn/i.test(`${link.text} ${link.href}`));
  const externalCheckout = checkoutLinks.find((link) => {
    if (!link.hostname || rootDomain(link.hostname) === currentRoot) return false;
    return link.external && !isKnownPaymentHost(link.hostname);
  });
  if (externalCheckout) {
    signals.push(signal({
      id: "technical-external-checkout",
      category: "technicalSignals",
      type: "warning",
      severity: "high",
      scoreImpact: -15,
      title: "Checkout may lead to another domain",
      shortExplanation: "A payment or checkout-like link points away from the current domain.",
      evidence: externalCheckout.href,
      selector: externalCheckout.selector,
      confidence: 0.78,
      recommendation: "Before paying, verify that the destination domain is an official payment provider."
    }));
  }

  const shortLinks = snapshot.links.filter((link) => SHORTENERS.includes(link.hostname));
  if (shortLinks.length) {
    signals.push(signal({
      id: "technical-shortened-links",
      category: "technicalSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -8,
      title: "Shortened links detected",
      shortExplanation: "Shorteners hide the final destination.",
      evidence: shortLinks.map((link) => link.href).slice(0, 3).join(", "),
      selector: shortLinks[0]?.selector,
      confidence: 0.92,
      recommendation: "Avoid shortened links on checkout, login and support flows."
    }));
  }

  const domainRisk = scoreDomainShape(url.hostname);
  if (domainRisk.risky) {
    signals.push(signal({
      id: "technical-suspicious-domain-shape",
      category: "technicalSignals",
      type: "warning",
      severity: domainRisk.severity,
      scoreImpact: domainRisk.scoreImpact,
      title: "Domain shape looks unusual",
      shortExplanation: domainRisk.reason,
      evidence: url.hostname,
      confidence: domainRisk.confidence,
      recommendation: "Compare the domain carefully with the brand name and avoid logging in if it imitates a known brand."
    }));
  }

  const typoBrand = detectBrandTypos(url.hostname);
  if (typoBrand) {
    signals.push(signal({
      id: "technical-brand-typo-domain",
      category: "technicalSignals",
      type: "danger",
      severity: "critical",
      scoreImpact: -30,
      title: "Domain may imitate a known brand",
      shortExplanation: "The domain resembles a known brand but is not an exact match.",
      evidence: `${url.hostname} ~ ${typoBrand}`,
      confidence: 0.72,
      recommendation: "Do not sign in through this page until the domain is independently verified."
    }));
  }

  const externalRatio = snapshot.links.length ? snapshot.links.filter((link) => link.external).length / snapshot.links.length : 0;
  if (snapshot.links.length > 20 && externalRatio > 0.55) {
    signals.push(signal({
      id: "technical-many-external-links",
      category: "technicalSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -7,
      title: "Unusually high external link ratio",
      shortExplanation: "A large share of links points to other domains.",
      evidence: `${Math.round(externalRatio * 100)}% external links`,
      confidence: 0.68,
      recommendation: "Verify external destinations before clicking payment, login or download links."
    }));
  }

  return signals;
}

function scoreDomainShape(hostname) {
  const labels = hostname.split(".");
  const subdomains = labels.slice(0, -2);
  const hasSuspiciousTld = SUSPICIOUS_TLDS.some((tld) => hostname.endsWith(tld));
  const hasManyHyphens = (hostname.match(/-/g) || []).length >= 3;
  const hasRandomLabel = labels.some(isRandomLookingLabel);
  const hasManySubdomains = subdomains.length >= 3;

  if (hasSuspiciousTld) return { risky: true, severity: "medium", scoreImpact: -8, reason: "The domain uses a TLD often seen in low-trust campaigns.", confidence: 0.58 };
  if (hasRandomLabel) return { risky: true, severity: "high", scoreImpact: -13, reason: "The URL contains long random-looking strings.", confidence: 0.72 };
  if (hasManyHyphens) return { risky: true, severity: "medium", scoreImpact: -7, reason: "The domain contains many hyphens.", confidence: 0.62 };
  if (hasManySubdomains) return { risky: true, severity: "medium", scoreImpact: -6, reason: "The URL has many subdomains.", confidence: 0.55 };
  return { risky: false };
}

function isRandomLookingLabel(label = "") {
  if (/[a-z]{6,}\d{3,}/i.test(label)) return true;
  if (label.length < 18) return false;
  const digits = (label.match(/\d/g) || []).length;
  if (digits >= 4) return true;
  const letters = label.replace(/[^a-z]/gi, "");
  if (letters.length < 18) return false;
  const vowels = (letters.match(/[aeiouy]/gi) || []).length;
  return vowels / letters.length < 0.22;
}

function detectBrandTypos(hostname) {
  const compact = hostname.replace(/[^a-z0-9]/gi, "").toLowerCase();
  return KNOWN_BRANDS.find((brand) => compact.includes(brand) && !hostname.split(".").includes(brand));
}

function isKnownPaymentHost(hostname = "") {
  return /paypal|stripe|payu|przelewy24|tpay|klarna|adyen|hotpay|blik|paynow|checkout|alipay|aliexpress/.test(hostname);
}
