import { signal, countMatches } from "../core/signal.js";

const SUSPICIOUS_PHRASES = [
  /scam|fake|replica|miracle|urgent|guaranteed|limited offer/gi,
  /szybki zysk|gwarantowany zarobek|ostatnia szansa|tylko teraz|cudowny|bez ryzyka/gi
];

export function analyzeContentSignals(snapshot, context = {}) {
  const signals = [];
  const text = snapshot.text || "";
  const pageType = context.pageType?.type || "generic";
  const sensitiveCategories = context.securityContext?.sensitiveCategories || [];
  const sensitiveContext =
    pageType === "login" ||
    pageType === "checkout" ||
    sensitiveCategories.some((item) => ["banking", "financial", "payment", "login", "government", "crypto"].includes(item));
  const commercialContext = pageType === "ecommerce" || pageType === "business" || pageType === "checkout";
  const informationalContext = pageType === "content" || pageType === "portfolio";
  const officialKnownDomain =
    context.securityContext?.bankingContext?.isOfficialBankingDomain || Boolean(context.securityContext?.platformContext?.officialPlatform);

  const phraseHits = SUSPICIOUS_PHRASES.flatMap((regex) => [...text.matchAll(regex)].map((match) => match[0]));
  if (phraseHits.length) {
    signals.push(signal({
      id: "content-suspicious-phrases",
      category: "contentSignals",
      type: "warning",
      severity: phraseHits.length > 2 ? "high" : "medium",
      scoreImpact: phraseHits.length > 2 ? -13 : -8,
      title: "Suspicious persuasion phrases detected",
      shortExplanation: "The page uses phrases often seen in high-pressure or low-trust offers.",
      evidence: phraseHits.slice(0, 5).join(", "),
      confidence: 0.72,
      recommendation: "Verify claims using sources outside this website."
    }));
  }

  const languageMix = detectLanguageMix(text);
  if (languageMix.mixed && !officialKnownDomain) {
    signals.push(signal({
      id: "content-language-mix",
      category: "contentSignals",
      type: "warning",
      severity: sensitiveContext || commercialContext ? "medium" : "low",
      scoreImpact: sensitiveContext || commercialContext ? -6 : -2,
      title: "Mixed languages detected",
      shortExplanation: "Heavy language mixing can indicate copied or automatically translated content.",
      evidence: languageMix.evidence,
      confidence: sensitiveContext || commercialContext ? 0.62 : 0.42,
      recommendation: "Check whether the company details and policies are written consistently."
    }));
  }

  const exclamations = countMatches(text, /!/g);
  const exclamationLimit = sensitiveContext || commercialContext ? 30 : 75;
  if (exclamations > exclamationLimit) {
    signals.push(signal({
      id: "content-many-exclamations",
      category: "contentSignals",
      type: "warning",
      severity: "low",
      scoreImpact: sensitiveContext || commercialContext ? -4 : -1,
      title: "Many exclamation marks",
      shortExplanation: "Overly emotional copy can be used to push quick decisions.",
      evidence: `${exclamations} exclamation marks`,
      confidence: sensitiveContext || commercialContext ? 0.58 : 0.4,
      recommendation: "Look for factual proof, not only excitement."
    }));
  }

  const capsWords = [...text.matchAll(/\b[\p{Lu}]{5,}\b/gu)].map((match) => match[0]);
  const compactTextLength = Math.max(1, text.replace(/\s/g, "").length);
  const capsRatio = capsWords.join("").length / compactTextLength;
  const capsLimit = sensitiveContext || commercialContext ? 18 : 80;
  const shouldFlagCaps =
    capsWords.length > capsLimit &&
    capsRatio > (sensitiveContext || commercialContext ? 0.035 : 0.12) &&
    !informationalContext;
  if (shouldFlagCaps) {
    signals.push(signal({
      id: "content-heavy-caps",
      category: "contentSignals",
      type: "warning",
      severity: "low",
      scoreImpact: sensitiveContext || commercialContext ? -4 : -1,
      title: "Excessive uppercase wording",
      shortExplanation: "Too much uppercase text can indicate aggressive marketing.",
      evidence: capsWords.slice(0, 8).join(", "),
      confidence: sensitiveContext || commercialContext ? 0.58 : 0.35,
      recommendation: "Do not let urgency copy replace verification."
    }));
  }

  const vagueClaims = [...text.matchAll(/najlepszy|rewolucyjny|gwarantowany|premium|trusted|verified|bezpieczny|skuteczny/gi)].length;
  const concreteData = [...text.matchAll(/\b\d{2,}\b|NIP|REGON|adres|certyfikat|case study|opinii|reviews/gi)].length;
  if (vagueClaims > 8 && concreteData < 4 && (sensitiveContext || commercialContext)) {
    signals.push(signal({
      id: "content-claims-without-proof",
      category: "contentSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -9,
      title: "Many claims, little evidence",
      shortExplanation: "The page makes broad claims but provides few concrete facts.",
      evidence: `${vagueClaims} claim words, ${concreteData} concrete proof markers`,
      confidence: 0.66,
      recommendation: "Look for independent proof: reviews, company data, certificates or real examples."
    }));
  }

  const textLength = text.replace(/\s/g, "").length;
  const thinLimit = pageType === "portfolio" || pageType === "content" ? 350 : 700;
  if (textLength < thinLimit && !officialKnownDomain) {
    const informationalPage = pageType === "portfolio" || pageType === "content" || pageType === "generic";
    signals.push(signal({
      id: "content-thin-page",
      category: "contentSignals",
      type: "warning",
      severity: informationalPage ? "low" : "medium",
      scoreImpact: informationalPage ? -3 : -7,
      title: "Very little content detected",
      shortExplanation: informationalPage
        ? "The page is short, so there is less visible context to verify."
        : "A thin page gives little information to verify the offer or company.",
      evidence: `${textLength} non-space characters`,
      confidence: 0.7,
      recommendation: informationalPage
        ? "Check external links or profile references if you need more context."
        : "Be careful if a purchase or login is requested without clear context."
    }));
  }

  return signals;
}

function detectLanguageMix(text) {
  const polish = [...text.matchAll(/\b(dostawa|koszyk|zwrot|regulamin|kontakt|kup|sklep|platn|firma)\b/gi)].length;
  const english = [...text.matchAll(/\b(shipping|checkout|refund|terms|contact|buy|store|payment|company)\b/gi)].length;
  return {
    mixed: polish >= 3 && english >= 3,
    evidence: `Polish markers: ${polish}, English markers: ${english}`
  };
}
