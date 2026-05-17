import { signal } from "../core/signal.js";
import { hostnameOf } from "./urlTools.js";
import { t } from "./i18n.js";

export function analyzeTransportSecurity(snapshot, securityContext = {}) {
  const signals = [];
  const https = snapshot.protocol === "https:";
  const sensitive = securityContext.sensitiveCategories || [];
  const hasLogin = sensitive.includes("login");
  const hasPayment = sensitive.includes("payment");
  const hasBanking = sensitive.includes("banking") || sensitive.includes("financial");
  const pageKind = securityContext.pageType?.type || "";

  if (https) {
    signals.push(signal({
      id: "connection-https-present",
      category: "connectionSecuritySignals",
      type: "positive",
      severity: "medium",
      scoreImpact: 8,
      title: "HTTPS connection",
      shortExplanation: t("httpsNotProof"),
      evidence: snapshot.url,
      confidence: 0.98,
      recommendation: "Still verify the domain, forms and payment destination.",
      whyItMatters: "HTTPS protects transport, but phishing sites can also use HTTPS.",
      layer: "connectionSecurity"
    }));
  } else {
    signals.push(signal({
      id: "connection-http-page",
      category: "connectionSecuritySignals",
      type: "danger",
      severity: hasLogin || hasPayment || hasBanking ? "critical" : "medium",
      scoreImpact: hasLogin || hasPayment || hasBanking ? -36 : -12,
      title: hasLogin || hasPayment || hasBanking ? "Sensitive page uses HTTP" : "Page uses HTTP",
      shortExplanation: hasLogin || hasPayment || hasBanking ? t("connectionNotSecureSensitive") : "The page is not loaded over an encrypted connection.",
      evidence: snapshot.url,
      confidence: 0.98,
      recommendation: hasLogin || hasPayment || hasBanking ? "Do not enter any sensitive data on this page." : "Avoid submitting personal data unless the page uses HTTPS.",
      whyItMatters: "HTTP traffic can be intercepted or modified in transit.",
      layer: "connectionSecurity"
    }));
  }

  for (const form of snapshot.forms || []) {
    if (!form.isHttpsAction && form.isSensitive) {
      signals.push(signal({
        id: `connection-sensitive-form-http-${form.selector || form.action}`,
        category: "connectionSecuritySignals",
        type: "danger",
        severity: "critical",
        scoreImpact: -34,
        title: "Sensitive form submits over HTTP",
        shortExplanation: "A login, payment or personal-data form appears to submit without HTTPS.",
        evidence: form.action || snapshot.url,
        selector: form.selector,
        confidence: 0.9,
        recommendation: "Do not submit this form.",
        whyItMatters: "Credentials, card data or personal identifiers can be exposed.",
        layer: "connectionSecurity"
      }));
    }
  }

  const httpLoginLinks = (snapshot.links || []).filter((link) => /^http:\/\//i.test(link.href) && /login|logowanie|account|konto|signin|checkout|payment|pay|platn/i.test(`${link.text} ${link.href}`));
  if (httpLoginLinks.length) {
    signals.push(signal({
      id: "connection-http-sensitive-links",
      category: "connectionSecuritySignals",
      type: "danger",
      severity: "critical",
      scoreImpact: -22,
      title: "Sensitive link points to HTTP",
      shortExplanation: "A login or payment-like link leads to an unencrypted address.",
      evidence: httpLoginLinks[0].href,
      selector: httpLoginLinks[0].selector,
      confidence: 0.84,
      recommendation: "Do not use this link for login or payment.",
      whyItMatters: "Sensitive actions should never move the user to HTTP.",
      layer: "connectionSecurity"
    }));
  }

  const httpIframes = (snapshot.iframes || []).filter((frame) => /^http:\/\//i.test(frame.src));
  if (httpIframes.length) {
    signals.push(signal({
      id: "connection-http-iframe",
      category: "connectionSecuritySignals",
      type: "warning",
      severity: https ? "high" : "medium",
      scoreImpact: https ? -16 : -8,
      title: "HTTP iframe detected",
      shortExplanation: "The page embeds content over HTTP.",
      evidence: httpIframes[0].src,
      selector: httpIframes[0].selector,
      confidence: 0.82,
      recommendation: "Avoid interacting with embedded login or payment frames.",
      whyItMatters: "Embedded HTTP content can weaken the security of the page.",
      layer: "connectionSecurity"
    }));
  }

  const mixedResources = (snapshot.resources || []).filter((item) => /^http:\/\//i.test(item.url));
  if (https && mixedResources.length) {
    const activeMixedResources = mixedResources.filter((item) => isActiveMixedResource(item));
    const passiveOnly = !activeMixedResources.length;
    const informationalPage = pageKind === "content" || pageKind === "portfolio" || pageKind === "generic";
    const seriousMixedContent = !passiveOnly || hasLogin || hasPayment || hasBanking;
    signals.push(signal({
      id: seriousMixedContent ? "connection-mixed-content" : "connection-passive-mixed-content",
      category: "connectionSecuritySignals",
      type: seriousMixedContent ? "warning" : "info",
      severity: seriousMixedContent ? "high" : "low",
      scoreImpact: seriousMixedContent ? -18 : informationalPage ? 0 : -2,
      title: seriousMixedContent ? "Mixed content detected" : "Passive mixed content detected",
      shortExplanation: seriousMixedContent
        ? "This HTTPS page loads scripts, styles or frames over HTTP."
        : "This HTTPS page loads lower-risk assets, such as images, over HTTP.",
      evidence: (seriousMixedContent ? activeMixedResources : mixedResources).slice(0, 3).map((item) => `${item.type}:${hostnameOf(item.url)}`).join(", "),
      confidence: seriousMixedContent ? 0.78 : 0.5,
      recommendation: seriousMixedContent
        ? "Do not trust sensitive actions until insecure resources are removed."
        : "This is worth fixing by the site owner, but it is not a strong fraud signal by itself.",
      whyItMatters: seriousMixedContent
        ? "Mixed active content can expose or alter parts of an otherwise HTTPS page."
        : "Passive mixed content can reduce privacy, but it usually does not prove impersonation or fraud.",
      layer: "connectionSecurity"
    }));
  }

  const redirectParams = detectRedirectParams(snapshot.url, snapshot.links || []);
  if (redirectParams.length) {
    const officialPlatform = Boolean(securityContext.officialPlatform);
    signals.push(signal({
      id: "connection-suspicious-redirect-params",
      category: "connectionSecuritySignals",
      type: officialPlatform ? "info" : "warning",
      severity: officialPlatform ? "low" : "medium",
      scoreImpact: officialPlatform ? 0 : -8,
      title: t("suspiciousRedirect"),
      shortExplanation: officialPlatform
        ? "Redirect-style parameters were found on an official platform. This is usually normal, but final destinations still matter."
        : "The URL or links contain redirect-like parameters used to send users elsewhere.",
      evidence: redirectParams.slice(0, 3).join(", "),
      confidence: 0.68,
      recommendation: officialPlatform ? "Be cautious with external destinations, but this signal alone is not a major risk here." : "Check the final destination before entering credentials.",
      whyItMatters: "Open redirects are often abused in phishing chains.",
      layer: "linkRisk"
    }));
  }

  return signals;
}

function isActiveMixedResource(item = {}) {
  const type = String(item.type || "").toLowerCase();
  const url = String(item.url || "").toLowerCase();
  if (/script|iframe|frame|stylesheet|css|link|fetch|xmlhttprequest|beacon/.test(type)) return true;
  if (/\.(js|css)(?:[?#]|$)/.test(url)) return true;
  return false;
}

function detectRedirectParams(pageUrl, links) {
  const names = ["redirect", "url", "next", "target", "continue", "return", "returnurl"];
  const found = [];
  for (const href of [pageUrl, ...links.map((link) => link.href)]) {
    try {
      const url = new URL(href);
      for (const name of names) {
        if (url.searchParams.has(name)) found.push(`${name}=${url.searchParams.get(name)}`);
      }
    } catch {
      // ignore
    }
  }
  return found;
}
