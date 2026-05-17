import { signal } from "../core/signal.js";
import { EXECUTABLE_EXTENSIONS, SHORTENERS } from "./registry.js";
import { hasIpHost, hostnameOf, rootDomain } from "./urlTools.js";
import { t } from "./i18n.js";

export function analyzeLinkRisks(snapshot, securityContext = {}) {
  const signals = [];
  const sensitive = securityContext.sensitiveCategories || [];
  const loginPayment = sensitive.includes("login") || sensitive.includes("payment") || sensitive.includes("banking") || sensitive.includes("financial");
  const officialPlatformName = securityContext.platformContext?.officialPlatform || securityContext.officialPlatform || "";
  const officialPlatform = Boolean(officialPlatformName);
  const currentRoot = rootDomain(snapshot.hostname || "");
  const links = snapshot.links || [];
  const buttons = snapshot.buttons || [];
  const combined = [...links, ...buttons.filter((button) => button.href)];

  const shortLinks = combined.filter((link) => SHORTENERS.includes(hostnameOf(link.href)));
  if (shortLinks.length) {
    const nearSensitive = shortLinks.some((link) => /login|logowanie|pay|payment|checkout|platn|blik|bank|konto/i.test(`${link.text} ${link.href}`)) || loginPayment;
    signals.push(signal({
      id: "links-shortener-detected",
      category: "linkRiskSignals",
      type: "warning",
      severity: nearSensitive ? "high" : "medium",
      scoreImpact: nearSensitive ? -18 : -8,
      title: nearSensitive ? t("shortenedPaymentLink") : "Shortened links detected",
      shortExplanation: "Shorteners hide the final destination.",
      evidence: shortLinks.slice(0, 3).map((link) => link.href).join(", "),
      selector: shortLinks[0].selector,
      confidence: 0.9,
      recommendation: nearSensitive ? "Do not use shortened links for login or payment." : "Expand and verify shortened links before clicking.",
      whyItMatters: "Hidden destinations make phishing and malware links harder to notice.",
      layer: "linkRisk"
    }));
  }

  const executableLinks = combined.filter((link) => EXECUTABLE_EXTENSIONS.some((ext) => cleanPath(link.href).endsWith(ext)));
  if (executableLinks.length) {
    const officialSameRootDownload = officialPlatform && !/GitHub/i.test(officialPlatformName) && executableLinks.every((link) => sameRootOrKnownCdn(snapshot.hostname, link.href, officialPlatformName));
    signals.push(signal({
      id: officialSameRootDownload ? "links-official-download-caution" : "links-executable-download",
      category: "linkRiskSignals",
      type: officialSameRootDownload ? "info" : "danger",
      severity: officialSameRootDownload ? "low" : officialPlatform ? "high" : "critical",
      scoreImpact: officialSameRootDownload ? 0 : officialPlatform ? -14 : -28,
      title: officialSameRootDownload ? "Oficjalne pobranie programu" : t("riskyDownload"),
      shortExplanation: officialSameRootDownload
        ? "Na oficjalnej stronie producenta pobieranie programu jest normalne."
        : "The page links to a downloadable file type often used to distribute malware.",
      evidence: executableLinks[0].href,
      selector: executableLinks[0].selector,
      confidence: officialSameRootDownload ? 0.72 : 0.86,
      recommendation: officialSameRootDownload ? "Sprawdz podpis lub wydawce instalatora po pobraniu." : "Download only from official vendors and verify release authors.",
      whyItMatters: officialSameRootDownload ? "Pliki instalacyjne nadal warto sprawdzac po pobraniu." : "Executable downloads can install malware or remote access tools.",
      layer: "linkRisk"
    }));
  }

  const redirectLinks = combined.filter((link) => /[?&](redirect|url|next|target|continue|return|returnurl)=/i.test(link.href));
  if (redirectLinks.length) {
    const externalRedirects = redirectLinks.filter((link) => {
      try {
        const url = new URL(link.href);
        const values = ["redirect", "url", "next", "target", "continue", "return", "returnurl"]
          .map((name) => url.searchParams.get(name))
          .filter(Boolean);
        return values.some((value) => {
          if (!/^https?:\/\//i.test(value)) return false;
          const target = new URL(value);
          return rootDomain(target.hostname) !== rootDomain(url.hostname);
        });
      } catch {
        return false;
      }
    });
    const harmlessOfficialRedirects = officialPlatform && !externalRedirects.length;
    signals.push(signal({
      id: "links-open-redirect-patterns",
      category: "linkRiskSignals",
      type: harmlessOfficialRedirects ? "info" : "warning",
      severity: harmlessOfficialRedirects ? "low" : loginPayment ? "high" : "medium",
      scoreImpact: harmlessOfficialRedirects ? 0 : loginPayment ? -14 : -6,
      title: "Redirect-style links detected",
      shortExplanation: harmlessOfficialRedirects
        ? "Official platforms often use internal redirect parameters. This is noted but not treated as a major risk."
        : "Some links use parameters commonly seen in redirect chains.",
      evidence: redirectLinks[0].href,
      selector: redirectLinks[0].selector,
      confidence: 0.68,
      recommendation: harmlessOfficialRedirects ? "Only worry if the redirect sends you to an unfamiliar external domain." : "Check the final destination before entering credentials.",
      whyItMatters: "Redirect chains can hide phishing destinations behind trusted-looking URLs.",
      layer: "linkRisk"
    }));
  }

  const ipLinks = combined.filter((link) => hasIpHost(hostnameOf(link.href)));
  if (ipLinks.length) {
    signals.push(signal({
      id: "links-ip-address-destination",
      category: "linkRiskSignals",
      type: "danger",
      severity: loginPayment ? "critical" : "high",
      scoreImpact: loginPayment ? -26 : -14,
      title: "Link points to IP address",
      shortExplanation: "A link uses a raw IP address instead of a normal domain.",
      evidence: ipLinks[0].href,
      selector: ipLinks[0].selector,
      confidence: 0.82,
      recommendation: "Avoid login, payment or download actions through raw IP links.",
      whyItMatters: "Raw IP links are harder for users to identify and verify.",
      layer: "linkRisk"
    }));
  }

  const externalCheckout = combined.find((link) => {
    const targetHost = hostnameOf(link.href);
    if (!targetHost || rootDomain(targetHost) === currentRoot) return false;
    if (!/checkout|payment|pay|platn|koszyk|cart|blik/i.test(`${link.text} ${link.href}`)) return false;
    return !isKnownPaymentHost(targetHost);
  });
  if (externalCheckout) {
    signals.push(signal({
      id: "links-external-checkout-unknown",
      category: "linkRiskSignals",
      type: "warning",
      severity: "high",
      scoreImpact: -16,
      title: "Checkout points to unfamiliar external domain",
      shortExplanation: "A payment or checkout-like link leaves the current domain and does not match a known payment provider.",
      evidence: externalCheckout.href,
      selector: externalCheckout.selector,
      confidence: 0.78,
      recommendation: "Verify the destination domain before paying.",
      whyItMatters: "Fake stores often move payment to unfamiliar or lookalike domains.",
      layer: "linkRisk"
    }));
  }

  const misleading = combined.find((link) => {
    const textHost = hostnameFromDisplayText(link.text);
    const hrefHost = hostnameOf(link.href);
    return textHost && hrefHost && rootDomain(textHost) !== rootDomain(hrefHost);
  });
  if (misleading) {
    signals.push(signal({
      id: "links-text-domain-mismatch",
      category: "linkRiskSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -7,
      title: "Link text does not match destination",
      shortExplanation: "A link displays one domain but points to another.",
      evidence: `${misleading.text} -> ${misleading.href}`,
      selector: misleading.selector,
      confidence: 0.7,
      recommendation: "Hover or copy links before trusting displayed text.",
      whyItMatters: "Misleading link text is a common social-engineering tactic.",
      layer: "linkRisk"
    }));
  }

  return signals;
}

function sameRootOrKnownCdn(currentHost = "", href = "", platformName = "") {
  const targetHost = hostnameOf(href);
  if (!targetHost) return false;
  if (rootDomain(targetHost) === rootDomain(currentHost)) return true;
  if (/NVIDIA/i.test(platformName) && /nvidia\.com$|nvidia\.cn$|nvidia\.eu$/i.test(targetHost)) return true;
  if (/Epic Games/i.test(platformName) && /epicgames\.com$|epicgamescdn\.com$/i.test(targetHost)) return true;
  if (/Microsoft/i.test(platformName) && /microsoft\.com$|windows\.com$/i.test(targetHost)) return true;
  if (/Apple/i.test(platformName) && /apple\.com$|mzstatic\.com$/i.test(targetHost)) return true;
  return false;
}

function cleanPath(href = "") {
  try {
    return new URL(href).pathname.toLowerCase();
  } catch {
    return href.toLowerCase().split("?")[0];
  }
}

function hostnameFromDisplayText(text = "") {
  const value = String(text).trim().toLowerCase();
  const normalized = value
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .replace(/\/$/, "");

  if (!/^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s]*)?$/.test(normalized)) return "";

  try {
    return new URL(value.startsWith("http") ? value : `https://${normalized}`).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

function isKnownPaymentHost(hostname = "") {
  return /paypal|stripe|payu|przelewy24|p24|tpay|klarna|adyen|hotpay|blik|paynow|checkout|alipay|aliexpress/.test(hostname);
}
