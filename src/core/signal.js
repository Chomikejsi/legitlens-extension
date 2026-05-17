export function signal({
  id,
  category,
  type = "info",
  severity = "low",
  scoreImpact = 0,
  title,
  shortExplanation,
  evidence = "",
  selector = "",
  confidence = 0.75,
  recommendation = "",
  affectedElement = "",
  whyItMatters = "",
  layer = ""
}) {
  return {
    id,
    category,
    type,
    severity,
    scoreImpact,
    title,
    shortExplanation,
    evidence: String(evidence || "").slice(0, 320),
    selector,
    confidence: Math.max(0, Math.min(1, confidence)),
    recommendation,
    affectedElement: affectedElement || selector,
    whyItMatters,
    layer
  };
}

export function hasAny(text, patterns) {
  const value = String(text || "").toLowerCase();
  return patterns.some((pattern) => {
    if (pattern instanceof RegExp) return pattern.test(text);
    return value.includes(String(pattern).toLowerCase());
  });
}

export function countMatches(text, regex) {
  return [...String(text || "").matchAll(regex)].length;
}

export function uniqueById(signals) {
  const seen = new Set();
  return signals.filter((item) => {
    if (!item?.id || seen.has(item.id)) return false;
    seen.add(item.id);
    return true;
  });
}
