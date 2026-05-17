import { signal } from "../core/signal.js";

export function analyzeDomainIntelligence(snapshot, context = {}) {
  const intel = snapshot.domainIntel;
  const official =
    context.bankingContext?.isOfficialBankingDomain ||
    Boolean(context.officialPlatform) ||
    Boolean(context.platformContext?.officialPlatform);
  const pageKind = context.pageType?.type || "generic";
  const sensitive = ["login", "checkout"].includes(pageKind) || context.sensitiveCategories?.some((item) => ["banking", "financial", "payment", "crypto", "government"].includes(item));
  const commerceOrBusiness = ["ecommerce", "business", "checkout"].includes(pageKind);

  if (!intel?.checked) {
    return [
      signal({
        id: "domain-intel-not-checked",
        category: "domainSecuritySignals",
        type: "info",
        severity: "low",
        scoreImpact: 0,
        title: "Domain age not checked",
        shortExplanation: "Domain registration data was not available in this local scan.",
        evidence: intel?.error || "RDAP not available",
        confidence: 0.45,
        recommendation: "For expensive purchases or login pages, verify the domain outside the website.",
        whyItMatters: "Fresh or hidden domains can be a risk signal, but missing public data alone is not proof of fraud.",
        layer: "domainTrust"
      })
    ];
  }

  const signals = [];

  if (Number.isFinite(intel.ageDays)) {
    if (!official && intel.ageDays < 30) {
      signals.push(signal({
        id: "domain-intel-very-fresh-domain",
        category: "domainSecuritySignals",
        type: "warning",
        severity: sensitive || commerceOrBusiness ? "high" : "medium",
        scoreImpact: sensitive ? -22 : commerceOrBusiness ? -15 : -8,
        title: "Very fresh domain",
        shortExplanation: "The domain appears to have been registered recently.",
        evidence: `${intel.rootDomain}: ${intel.ageDays} days old`,
        confidence: 0.86,
        recommendation: "Be extra careful with payments, logins and personal data on newly registered domains.",
        whyItMatters: "Fraud campaigns often use short-lived domains that disappear after collecting money or credentials.",
        layer: "domainTrust"
      }));
    } else if (!official && intel.ageDays < 90) {
      signals.push(signal({
        id: "domain-intel-fresh-domain",
        category: "domainSecuritySignals",
        type: "warning",
        severity: commerceOrBusiness || sensitive ? "medium" : "low",
        scoreImpact: commerceOrBusiness || sensitive ? -9 : -4,
        title: "Fresh domain",
        shortExplanation: "The domain is relatively new, so it deserves a little more verification.",
        evidence: `${intel.rootDomain}: ${intel.ageDays} days old`,
        confidence: 0.78,
        recommendation: "Look for independent reviews and matching company details before trusting the site.",
        whyItMatters: "New domains can be legitimate, but they have less visible reputation history.",
        layer: "domainTrust"
      }));
    } else if (intel.ageDays >= 365) {
      signals.push(signal({
        id: "domain-intel-established-domain",
        category: "domainSecuritySignals",
        type: "positive",
        severity: "low",
        scoreImpact: official ? 5 : 3,
        title: "Established domain",
        shortExplanation: "The domain has existed for a longer time.",
        evidence: `${intel.rootDomain}: about ${Math.floor(intel.ageDays / 365)} year(s) old`,
        confidence: 0.76,
        recommendation: "Still verify checkout, forms and external links before sharing sensitive data.",
        whyItMatters: "Older domains are easier to build reputation around, although age alone does not prove safety.",
        layer: "domainTrust"
      }));
    }
  }

  if (!official && intel.registrantHidden && (commerceOrBusiness || sensitive)) {
    signals.push(signal({
      id: "domain-intel-owner-hidden",
      category: "domainSecuritySignals",
      type: "warning",
      severity: sensitive ? "medium" : "low",
      scoreImpact: sensitive ? -7 : -4,
      title: "Domain owner not visible in public data",
      shortExplanation: "Public registration data does not clearly expose the domain owner.",
      evidence: intel.rootDomain,
      confidence: 0.62,
      recommendation: "Check whether the website itself clearly shows legal company details.",
      whyItMatters: "Hidden public ownership is common because of privacy rules, but stores and login pages should still identify the operator clearly on the site.",
      layer: "domainTrust"
    }));
  } else if (intel.registrantName && (commerceOrBusiness || official)) {
    signals.push(signal({
      id: "domain-intel-owner-visible",
      category: "domainSecuritySignals",
      type: "positive",
      severity: "low",
      scoreImpact: 3,
      title: "Domain owner visible",
      shortExplanation: "Public registration data exposes an organization or registrant name.",
      evidence: intel.registrantName,
      confidence: 0.68,
      recommendation: "Compare this owner with the company details shown on the website.",
      whyItMatters: "Matching website and registration details increase trust.",
      layer: "domainTrust"
    }));
  }

  if (intel.registrar && !official && commerceOrBusiness) {
    signals.push(signal({
      id: "domain-intel-registrar-info",
      category: "domainSecuritySignals",
      type: "info",
      severity: "low",
      scoreImpact: 0,
      title: "Registrar information found",
      shortExplanation: "Public RDAP data includes registrar information.",
      evidence: intel.registrar,
      confidence: 0.58,
      recommendation: "Use this only as supporting context, not as a safety guarantee.",
      whyItMatters: "Registrar data helps explain the domain, but it does not verify the seller.",
      layer: "domainTrust"
    }));
  }

  return signals;
}
