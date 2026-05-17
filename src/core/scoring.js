const CATEGORY_LIMITS = {
  domainSecuritySignals: { positive: 24, negative: 54 },
  connectionSecuritySignals: { positive: 12, negative: 48 },
  sensitiveFormSecuritySignals: { positive: 4, negative: 58 },
  linkRiskSignals: { positive: 4, negative: 38 },
  platformSignals: { positive: 14, negative: 28 },
  polishScamSignals: { positive: 4, negative: 64 },
  reputationSignals: { positive: 16, negative: 22 },
  socialEngineeringSignals: { positive: 2, negative: 24 },
  visualTrustSignals: { positive: 2, negative: 18 },
  browserSecuritySignals: { positive: 2, negative: 42 },
  falsePositiveSignals: { positive: 30, negative: 0 },
  aiContextSignals: { positive: 4, negative: 42 },
  technicalSignals: { positive: 18, negative: 34 },
  companyTrustSignals: { positive: 22, negative: 30 },
  ecommerceSignals: { positive: 16, negative: 30 },
  contentSignals: { positive: 10, negative: 22 },
  uiSignals: { positive: 10, negative: 20 },
  reviewSignals: { positive: 10, negative: 18 },
  formSignals: { positive: 14, negative: 30 }
};

const SEVERITY_MULTIPLIER = {
  low: 0.7,
  medium: 1,
  high: 1.35,
  critical: 1.8
};

export function scoreSignals(groupedSignals, pageType = null) {
  const signalGroups = onlySignalGroups(groupedSignals);
  const allSignals = Object.values(signalGroups).flat();
  let score = contextBaseline(pageType);
  const categoryBreakdown = {};

  for (const [category, signals] of Object.entries(signalGroups)) {
    const limits = CATEGORY_LIMITS[category] || { positive: 10, negative: 20 };
    let positive = 0;
    let negative = 0;

    for (const item of signals) {
      const weighted = Math.abs(item.scoreImpact) * item.confidence * (SEVERITY_MULTIPLIER[item.severity] || 1);
      if (item.type === "positive") positive += weighted;
      if (item.type === "warning" || item.type === "danger") negative += weighted;
    }

    positive = Math.min(positive, limits.positive);
    negative = Math.min(negative, limits.negative);
    score += positive;
    score -= negative;
    categoryBreakdown[category] = {
      positive: Math.round(positive * 10) / 10,
      negative: Math.round(negative * 10) / 10,
      net: Math.round((positive - negative) * 10) / 10
    };
  }

  const criticalCount = allSignals.filter((item) => isHardCriticalSignal(item, allSignals, pageType)).length;
  if (criticalCount) score -= Math.min(28, criticalCount * 14);

  const lowInformationCount = allSignals.filter((item) => item.id.includes("missing") || item.id.includes("not-found")).length;
  const strictInfoRequired = pageType?.type === "ecommerce" || pageType?.type === "checkout" || pageType?.type === "login";
  const moderateInfoRequired = pageType?.type === "business";
  if (strictInfoRequired) {
    if (lowInformationCount >= 4) score = Math.min(score, 74);
    if (lowInformationCount >= 7) score = Math.min(score, 62);
  } else if (moderateInfoRequired && lowInformationCount >= 5) {
    score = Math.min(score, 78);
  } else if (lowInformationCount >= 8) {
    score = Math.min(score, 82);
  }

  if (isSafeInformationalProtected(allSignals) && !hasUserContentRisk(allSignals)) {
    score = Math.max(score, officialKnown(allSignals) ? 86 : 74);
  }

  const normalizedScore = Math.max(0, Math.min(100, Math.round(score)));
  const layerScores = buildLayerScores(allSignals, pageType);
  const cappedScore = applySecurityCaps(normalizedScore, allSignals, pageType);
  return {
    score: cappedScore,
    finalScore: cappedScore,
    status: statusFor(cappedScore),
    layers: layerScores,
    categoryBreakdown,
    explainability: buildExplainability(allSignals, pageType)
  };
}

function statusFor(score) {
  if (score <= 30) return "High risk";
  if (score <= 60) return "Suspicious";
  if (score <= 80) return "Mostly safe";
  return "Safe";
}

export function onlySignalGroups(groupedSignals) {
  return Object.fromEntries(Object.entries(groupedSignals).filter(([, value]) => Array.isArray(value)));
}

function contextBaseline(pageType) {
  if (pageType?.type === "portfolio" || pageType?.type === "content") return 76;
  if (pageType?.type === "generic") return 72;
  if (pageType?.type === "business") return 70;
  return 68;
}

function buildLayerScores(signals, pageType) {
  const layers = {
    domainTrustScore: scoreLayer(signals, "domainTrust", pageType?.type === "portfolio" ? 60 : 70),
    brandTrustScore: scoreLayer(signals, "brandTrust", 82),
    technicalTrustScore: scoreLayerMulti(signals, ["technicalTrust", "connectionSecurity"], 84),
    paymentTrustScore: scoreLayerMulti(signals, ["paymentTrust", "formRisk"], pageType?.type === "checkout" ? 72 : 84),
    contentTrustScore: scoreLayerMulti(signals, ["contentTrust", "contentRisk"], 78),
    uxTrustScore: scoreLayer(signals, "uxTrust", 82),
    reputationTrustScore: scoreLayer(signals, "reputationTrust", pageType?.type === "ecommerce" ? 72 : 78),
    visualTrustScore: scoreLayer(signals, "visualTrust", 84),
    socialEngineeringTrustScore: scoreLayer(signals, "socialEngineeringTrust", 84),
    aiContextTrustScore: scoreLayer(signals, "aiContextTrust", 78),
    connectionSecurityScore: scoreLayer(signals, "connectionSecurity", 82),
    pageContextScore: contextBaseline(pageType),
    contentRiskScore: scoreLayer(signals, "contentRisk", 78),
    formRiskScore: scoreLayer(signals, "formRisk", pageType?.type === "login" || pageType?.type === "checkout" ? 72 : 82),
    linkRiskScore: scoreLayer(signals, "linkRisk", 82)
  };
  layers.finalScore = Math.round(
    layers.domainTrustScore * 0.16 +
      layers.brandTrustScore * 0.1 +
      layers.technicalTrustScore * 0.12 +
      layers.paymentTrustScore * 0.12 +
      layers.contentTrustScore * 0.1 +
      layers.uxTrustScore * 0.06 +
      layers.reputationTrustScore * 0.1 +
      layers.visualTrustScore * 0.06 +
      layers.socialEngineeringTrustScore * 0.08 +
      layers.aiContextTrustScore * 0.1
  );
  return layers;
}

function scoreLayer(signals, layer, baseline) {
  let value = baseline;
  for (const item of signals.filter((signalItem) => signalItem.layer === layer)) {
    const weighted = Math.abs(item.scoreImpact) * item.confidence * (SEVERITY_MULTIPLIER[item.severity] || 1);
    if (item.type === "positive") value += weighted;
    if (item.type === "warning" || item.type === "danger") value -= weighted;
  }
  return Math.max(0, Math.min(100, Math.round(value)));
}

function scoreLayerMulti(signals, layers, baseline) {
  let value = baseline;
  for (const item of signals.filter((signalItem) => layers.includes(signalItem.layer))) {
    const weighted = Math.abs(item.scoreImpact) * item.confidence * (SEVERITY_MULTIPLIER[item.severity] || 1);
    if (item.type === "positive") value += weighted;
    if (item.type === "warning" || item.type === "danger") value -= weighted;
  }
  return Math.max(0, Math.min(100, Math.round(value)));
}

function applySecurityCaps(score, signals, pageType) {
  let capped = score;
  const ids = new Set(signals.map((item) => item.id));
  const critical = signals.filter((item) => isHardCriticalSignal(item, signals, pageType));
  const pageKind = pageType?.type || "";
  const sensitiveFlow = hasSensitiveFlow(signals, pageType);
  const safeInformational = isSafeInformationalProtected(signals);

  if (ids.has("connection-http-page") && pageKind === "login") capped = Math.min(capped, 30);
  if (ids.has("connection-http-page") && pageKind === "checkout") capped = Math.min(capped, 20);
  if (signals.some((item) => item.id.includes("banking") && item.severity === "critical") && ids.has("connection-http-page")) capped = Math.min(capped, 15);
  if (ids.has("banking-possible-impersonation")) capped = Math.min(capped, 35);
  if (ids.has("banking-financial-page-unofficial-domain") && sensitiveFlow) capped = Math.min(capped, 35);
  if (hasSignalPrefix(signals, "forms-login-on-impersonation-domain")) capped = Math.min(capped, 10);
  if (hasSignalPrefix(signals, "forms-code-on-suspicious-domain")) capped = Math.min(capped, 10);
  if (hasSignalPrefix(signals, "forms-seed-phrase")) capped = Math.min(capped, 5);
  if (ids.has("banking-possible-impersonation") && signals.some((item) => item.id.includes("password") || item.id.includes("login"))) capped = Math.min(capped, 5);
  if (signals.some((item) => item.id.startsWith("typo-brand-impersonation") && item.severity === "critical")) capped = Math.min(capped, 35);
  if (hasSignalPrefix(signals, "polish-scam-small-surcharge") && sensitiveFlow) capped = Math.min(capped, 30);
  if (hasSignalPrefix(signals, "polish-scam-parcel-phishing") && (sensitiveFlow || hasSignalPrefix(signals, "polish-scam-small-surcharge"))) capped = Math.min(capped, 35);
  if (hasSignalPrefix(signals, "polish-brand-text-impersonation") && sensitiveFlow) capped = Math.min(capped, 35);
  if (hasSignalPrefix(signals, "ai-context-sensitive-data-mismatch") && sensitiveFlow) capped = Math.min(capped, 35);
  if (hasSignalPrefix(signals, "ai-context-courier-payment-mismatch") && sensitiveFlow) capped = Math.min(capped, 20);
  if (critical.length >= 3) capped = Math.min(capped, 25);
  if (hasHardScamEvidence(signals, pageType)) capped = 0;
  if (safeInformational && !hasHardScamEvidence(signals, pageType) && !hasUserContentRisk(signals)) capped = Math.max(capped, officialKnown(signals) ? 86 : 70);
  if (pageKind === "ecommerce" && !hasHardScamEvidence(signals, pageType) && !sensitiveFlow && !signals.some((item) => /banking-possible-impersonation|typo-brand-impersonation/i.test(item.id))) {
    capped = Math.max(capped, 35);
  }
  return Math.max(0, Math.min(100, Math.round(capped)));
}

function hasSignalPrefix(signals, prefix) {
  return signals.some((item) => item.id === prefix || item.id.startsWith(`${prefix}-`));
}

function hasHardScamEvidence(signals, pageType) {
  const pageKind = pageType?.type || "";
  const hasSensitiveForm = signals.some((item) =>
    /forms-password|forms-login|forms-code|forms-card|forms-seed|connection-sensitive-form-http/i.test(item.id)
  );
  const hasFakeBank = hasSignalPrefix(signals, "banking-possible-impersonation");
  const hasBrandImpersonation = signals.some((item) => item.id.startsWith("typo-brand-impersonation") && item.severity === "critical");
  const marketplaceOutside = hasSignalPrefix(signals, "platform-marketplace-outside-payment") || hasSignalPrefix(signals, "platform-allegro-outside-payment");
  const hardPolishScam = signals.some((item) =>
    /^polish-scam-(blik-code|bank-data-request|small-surcharge|parcel-phishing|account-block)|^ai-context-courier-payment-mismatch/.test(item.id) &&
    item.severity === "critical"
  );

  if (hasSignalPrefix(signals, "forms-seed-phrase")) return true;
  if (hasSignalPrefix(signals, "forms-login-on-impersonation-domain")) return true;
  if (hasSignalPrefix(signals, "forms-code-on-suspicious-domain")) return true;
  if (hasSignalPrefix(signals, "forms-password-http")) return true;
  if (hasSignalPrefix(signals, "forms-card-unknown-checkout") && signals.some((item) => item.id.startsWith("forms-card-unknown-checkout") && item.severity === "critical")) return true;
  if (hasFakeBank && hasSensitiveForm) return true;
  if (hasBrandImpersonation && hasSensitiveForm) return true;
  if (hardPolishScam && (hasSensitiveForm || marketplaceOutside || hasSignalPrefix(signals, "ai-context-courier-payment-mismatch") || hasSignalPrefix(signals, "polish-scam-small-surcharge"))) return true;
  if (hasSignalPrefix(signals, "connection-sensitive-form-http") && (pageKind === "login" || pageKind === "checkout")) return true;
  if (hasSignalPrefix(signals, "browser-crypto-wallet-trap")) return true;
  return false;
}

function isHardCriticalSignal(item, signals, pageType) {
  if (item.severity !== "critical" && item.type !== "danger") return false;
  if (/forms-seed|forms-login-on-impersonation|forms-code-on-suspicious|forms-password-http|connection-sensitive-form-http|banking-possible-impersonation|typo-brand-impersonation|browser-crypto-wallet-trap/i.test(item.id)) return true;
  if (/polish-scam|ai-context-courier-payment-mismatch|platform-marketplace-outside-payment|platform-allegro-outside-payment/i.test(item.id)) {
    return hasSensitiveFlow(signals, pageType) || hasSignalPrefix(signals, "polish-scam-small-surcharge") || hasSignalPrefix(signals, "platform-marketplace-outside-payment") || hasSignalPrefix(signals, "platform-allegro-outside-payment");
  }
  return false;
}

function hasSensitiveFlow(signals, pageType) {
  const pageKind = pageType?.type || "";
  return pageKind === "login" ||
    pageKind === "checkout" ||
    signals.some((item) => /forms-password|forms-login|forms-code|forms-card|forms-payment|forms-seed|connection-sensitive-form-http|sensitive-data-mismatch|browser-crypto-wallet-trap/i.test(item.id));
}

function isSafeInformationalProtected(signals) {
  return signals.some((item) => item.id === "false-positive-safe-informational-context");
}

function officialKnown(signals) {
  return signals.some((item) => /^platform-official-|^banking-official-domain|false-positive-official-domain-context/.test(item.id));
}

function hasUserContentRisk(signals) {
  return signals.some((item) => /shortener|executable|download|outside-payment|external-checkout|marketplace-outside|github-release-download|crypto-wallet/i.test(item.id));
}

function buildExplainability(signals, pageType) {
  const positives = signals
    .filter((item) => item.type === "positive")
    .sort((a, b) => Math.abs(b.scoreImpact) * b.confidence - Math.abs(a.scoreImpact) * a.confidence)
    .slice(0, 3);

  const risks = signals
    .filter((item) => isUserImportantRisk(item, pageType))
    .sort((a, b) => riskImportance(b, pageType) - riskImportance(a, pageType))
    .slice(0, 3);

  return {
    topPositiveSignals: positives,
    topRisks: risks,
    mostImportantRecommendation: risks[0]?.recommendation || "No major visible risk stands out, but still verify the site before sharing sensitive data.",
    manualChecks: [
      "Check whether company name, address and tax identifier match each other.",
      "Verify return policy and delivery terms before buying.",
      "Avoid direct bank transfer if the store has weak trust signals.",
      "Search the brand/domain outside the site when the offer feels unusually urgent or cheap."
    ]
  };
}

function isUserImportantRisk(item, pageType) {
  if (item.type !== "danger" && item.type !== "warning") return false;
  if (item.severity === "critical" || item.severity === "high") return true;
  if (isLowPriorityContextNoise(item, pageType)) return false;
  if (item.layer === "domainTrust" || item.layer === "formRisk") return true;
  if (item.layer === "connectionSecurity") return !/passive-mixed-content/i.test(item.id);
  if (item.layer === "linkRisk") return isMeaningfulLinkRisk(item, pageType);
  if (item.category === "sensitiveFormSecuritySignals" || item.category === "domainSecuritySignals" || item.category === "polishScamSignals" || item.category === "aiContextSignals") return true;
  if (item.category === "connectionSecuritySignals") return !/passive-mixed-content/i.test(item.id);
  if (item.severity === "low") return false;
  return Math.abs(item.scoreImpact) >= 7;
}

function riskImportance(item, pageType) {
  const severityRank = { critical: 100, high: 72, medium: 38, low: 12 };
  const layerRank = {
    domainTrust: 34,
    connectionSecurity: 32,
    formRisk: 30,
    linkRisk: 24,
    contentRisk: 10
  };
  let score = severityRank[item.severity] || 0;
  score += layerRank[item.layer] || 0;
  score += Math.abs(item.scoreImpact || 0) * 1.2;
  score += (item.confidence || 0) * 8;
  if (/impersonation|http|password|payment|card|cvv|seed|punycode|shortener|executable|mixed-content|checkout|polish-scam|blik|courier|parcel|brand-text/i.test(item.id)) score += 28;
  if (/missing|not-found|thin|email|phone|address|tax-id|footer-details/i.test(item.id)) score -= 34;
  if (isLowPriorityContextNoise(item, pageType)) score -= 60;
  return score;
}

function isLowPriorityContextNoise(item, pageType) {
  const pageKind = pageType?.type || "generic";
  const lowRiskContentIssue = /content-heavy-caps|content-many-exclamations|content-language-mix|content-thin-page|content-claims-without-proof/i.test(item.id);
  const lowTrustBusinessData = /missing|not-found|thin|email|phone|address|tax-id|footer-details|reviews-not-found/i.test(item.id);
  const passiveMixedContent = /passive-mixed-content/i.test(item.id);
  const softDomainShape = /typo-chaotic-domain-shape/i.test(item.id);

  if (passiveMixedContent) return true;
  if (softDomainShape && (pageKind === "content" || pageKind === "portfolio" || pageKind === "generic" || pageKind === "app" || pageKind === "business")) return true;
  if (item.severity === "low" && (pageKind === "content" || pageKind === "portfolio" || pageKind === "generic")) return true;
  if ((pageKind === "content" || pageKind === "portfolio") && (lowRiskContentIssue || lowTrustBusinessData)) return true;
  if (pageKind === "content" && /company|review|ecommerce|uiSignals/i.test(item.category)) return true;
  if (pageKind === "portfolio" && /company|review|ecommerce/i.test(item.category)) return true;
  return false;
}

function isMeaningfulLinkRisk(item, pageType) {
  if (/shortener|executable|ip-address|external-checkout|http-sensitive|payment|login/i.test(item.id)) return true;
  if (/text-domain-mismatch|open-redirect|redirect/i.test(item.id)) {
    return pageType?.type === "login" || pageType?.type === "checkout" || pageType?.type === "ecommerce" || Math.abs(item.scoreImpact || 0) >= 10;
  }
  return Math.abs(item.scoreImpact || 0) >= 7;
}
