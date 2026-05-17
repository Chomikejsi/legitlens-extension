import { signal } from "../core/signal.js";
import { allKnownBrands, HIGH_RISK_TERMS, SUSPICIOUS_TLDS } from "./registry.js";
import { compactHost, deobfuscateBrandText, isOfficialHost, levenshtein, normalizeHost, rootDomain } from "./urlTools.js";

export function detectTyposquatting(snapshot, securityContext = {}) {
  const signals = [];
  const hostname = normalizeHost(snapshot.hostname);
  const root = rootDomain(hostname);
  const compact = compactHost(root);
  const deobfuscated = deobfuscateBrandText(root);
  const rootLabel = root.split(".")[0] || root;
  const rootTokens = rootLabel.split(/[-._\d]+/).filter(Boolean).map(compactHost);
  const isSensitive = securityContext.sensitiveCategories?.length > 0;
  const matchedOfficial = allKnownBrands().find((brand) => isOfficialHost(hostname, brand.domains));

  if (hostname.includes("xn--")) {
    signals.push(signal({
      id: "typo-punycode-domain",
      category: "domainSecuritySignals",
      type: "danger",
      severity: isSensitive ? "critical" : "high",
      scoreImpact: isSensitive ? -30 : -18,
      title: "Punycode domain detected",
      shortExplanation: "The domain uses IDN/punycode, which can be used for homograph attacks.",
      evidence: hostname,
      confidence: 0.84,
      recommendation: "Be very careful before logging in or paying on this domain.",
      whyItMatters: "Punycode can make a fake domain look visually similar to a trusted brand.",
      layer: "domainTrust"
    }));
  }

  const suspiciousTld = SUSPICIOUS_TLDS.find((tld) => hostname.endsWith(tld));
  if (suspiciousTld) {
    signals.push(signal({
      id: "typo-suspicious-tld",
      category: "domainSecuritySignals",
      type: "warning",
      severity: isSensitive ? "high" : "medium",
      scoreImpact: isSensitive ? -12 : -6,
      title: "Suspicious TLD",
      shortExplanation: "This top-level domain is often seen in low-trust campaigns.",
      evidence: suspiciousTld,
      confidence: 0.58,
      recommendation: "Treat this as a risk amplifier, especially near login or payment flows.",
      whyItMatters: "TLD alone does not prove fraud, but it matters when combined with brand or form risks.",
      layer: "domainTrust"
    }));
  }

  const labels = hostname.split(".");
  const longLabel = labels.find((label) => label.length > 32);
  const manyDots = labels.length >= 5;
  const manyHyphens = (hostname.match(/-/g) || []).length >= 3;
  const randomLooking = labels.find(isRandomLookingLabel);

  if (longLabel || manyDots || manyHyphens || randomLooking) {
    signals.push(signal({
      id: "typo-chaotic-domain-shape",
      category: "domainSecuritySignals",
      type: "warning",
      severity: isSensitive ? "high" : "medium",
      scoreImpact: isSensitive ? -14 : -7,
      title: "Domain shape looks risky",
      shortExplanation: "The domain has many dots, hyphens, long labels or random-looking text.",
      evidence: hostname,
      confidence: 0.66,
      recommendation: "Verify the domain manually before sharing data.",
      whyItMatters: "Fraud campaigns often use generated or overly decorated domains.",
      layer: "domainTrust"
    }));
  }

  for (const brand of allKnownBrands()) {
    if (matchedOfficial?.name === brand.name) continue;
    const brandAlias = brand.aliases.find((alias) => {
      const compactAlias = compactHost(alias);
      if (compactAlias.length < 4) return false;
      if (compactAlias.length <= 5) {
        return rootTokens.includes(compactAlias) ||
          deobfuscated === compactAlias ||
          levenshtein(deobfuscated, compactAlias) <= 1 ||
          (hasHighRiskHostTerm(hostname) && (compact.startsWith(compactAlias) || compact.endsWith(compactAlias)));
      }
      return compact.includes(compactAlias) || deobfuscated.includes(compactAlias) || levenshtein(deobfuscated, compactAlias) <= 1;
    });
    if (!brandAlias) continue;

    const highRiskTerms = HIGH_RISK_TERMS.filter((term) => hostname.includes(term));
    const severity = securityContext.bankingContext?.suspectedBank === brand.name || highRiskTerms.length ? "critical" : "high";
    signals.push(signal({
      id: `typo-brand-impersonation-${compactHost(brand.name)}`,
      category: "domainSecuritySignals",
      type: "danger",
      severity,
      scoreImpact: severity === "critical" ? -32 : -20,
      title: "Known brand appears in unofficial domain",
      shortExplanation: "The domain contains or resembles a known brand, but it is not an official domain for that brand.",
      evidence: `${hostname} ~ ${brand.name}`,
      confidence: highRiskTerms.length ? 0.86 : 0.74,
      recommendation: "Do not log in through this address. Open the service from a bookmark or by typing the official domain.",
      whyItMatters: "Brand + login/security wording on unofficial domains is a common phishing pattern.",
      layer: "domainTrust"
    }));
    break;
  }

  return signals;
}

function hasHighRiskHostTerm(hostname = "") {
  return HIGH_RISK_TERMS.some((term) => hostname.includes(term));
}

function isRandomLookingLabel(label = "") {
  if (/[a-z]{6,}\d{3,}/i.test(label)) return true;
  if (label.length < 18) return false;
  const digits = (label.match(/\d/g) || []).length;
  if (digits >= 4) return true;
  const letters = label.replace(/[^a-z]/gi, "");
  if (letters.length < 18) return false;
  const vowels = (letters.match(/[aeiouy]/gi) || []).length;
  const vowelRatio = vowels / letters.length;
  return vowelRatio < 0.22;
}
