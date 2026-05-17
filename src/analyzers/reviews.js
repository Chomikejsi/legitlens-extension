import { signal } from "../core/signal.js";
import { isCommerceLike } from "../core/classifier.js";

export function analyzeReviewSignals(snapshot, context = {}) {
  const signals = [];
  const commerceLike = isCommerceLike(context.pageType);
  if (!commerceLike && context.pageType?.type !== "business") return signals;
  const reviewElements = snapshot.elements.filter((item) => /opinia|opinie|review|testimonial|gwiazdk|stars|trusted by|zaufali/i.test(`${item.text} ${item.className} ${item.id}`));

  if (!reviewElements.length) {
    signals.push(signal({
      id: "reviews-section-missing",
      category: "reviewSignals",
      type: "warning",
      severity: "low",
      scoreImpact: -5,
      title: "No obvious reviews/social proof section",
      shortExplanation: "No clear review or social proof section was detected.",
      evidence: "No review markers found",
      confidence: 0.62,
      recommendation: "For unknown stores, look for independent reviews outside the website."
    }));
    return signals;
  }

  signals.push(signal({
    id: "reviews-section-found",
    category: "reviewSignals",
    type: "positive",
    severity: "low",
    scoreImpact: 4,
    title: "Review/social proof section detected",
    shortExplanation: "The page appears to contain reviews, testimonials or trust proof.",
    evidence: reviewElements[0].text,
    selector: reviewElements[0].selector,
    confidence: 0.7,
    recommendation: "Check whether the reviews contain dates, details and believable variety."
  }));

  const reviewTexts = reviewElements.map((item) => normalizeReviewText(item.text)).filter((text) => text.length > 20);
  const repeated = findRepeatedReviews(reviewTexts);
  if (repeated) {
    signals.push(signal({
      id: "reviews-repeated-text",
      category: "reviewSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -9,
      title: "Repeated review-like text detected",
      shortExplanation: "Repeated testimonials can indicate copied or fake social proof.",
      evidence: repeated.slice(0, 180),
      selector: reviewElements.find((item) => normalizeReviewText(item.text) === repeated)?.selector,
      confidence: 0.74,
      recommendation: "Search for reviews outside the site before trusting these testimonials."
    }));
  }

  const genericCount = reviewTexts.filter((text) => /super|polecam|great|amazing|best|excellent|szybko|rewelacja/i.test(text) && text.length < 80).length;
  if (genericCount >= 3) {
    signals.push(signal({
      id: "reviews-generic",
      category: "reviewSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -7,
      title: "Reviews look generic",
      shortExplanation: "Several review-like texts are short and lack concrete details.",
      evidence: `${genericCount} generic review snippets`,
      selector: reviewElements[0]?.selector,
      confidence: 0.66,
      recommendation: "Look for reviews with dates, product details and verifiable authors."
    }));
  }

  const hasDates = reviewTexts.some((text) => /\b(20\d{2}|\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|stycz|lut|mar|apr|maj|jun|lip|sie|wrz|paź|lis|gru)\b/i.test(text));
  const hasNames = reviewTexts.some((text) => /\b[A-ZĄĆĘŁŃÓŚŹŻ][a-ząćęłńóśźż]{2,}\s+[A-ZĄĆĘŁŃÓŚŹŻ]\.?/.test(text));
  if (!hasDates && reviewTexts.length >= 3) {
    signals.push(signal({
      id: "reviews-without-dates",
      category: "reviewSignals",
      type: "warning",
      severity: "low",
      scoreImpact: -4,
      title: "Reviews have no visible dates",
      shortExplanation: "Undated reviews are harder to verify.",
      evidence: "No date markers found in review snippets",
      selector: reviewElements[0]?.selector,
      confidence: 0.6,
      recommendation: "Give more trust to dated, specific and externally verifiable reviews."
    }));
  }

  if (!hasNames && reviewTexts.length >= 3) {
    signals.push(signal({
      id: "reviews-without-names",
      category: "reviewSignals",
      type: "info",
      severity: "low",
      scoreImpact: -2,
      title: "Reviews lack identifiable authors",
      shortExplanation: "Reviews without names or details carry less trust.",
      evidence: "No clear author markers found",
      selector: reviewElements[0]?.selector,
      confidence: 0.54,
      recommendation: "Do not rely only on anonymous testimonials."
    }));
  }

  const trustedBy = reviewElements.find((item) => /trusted by|zaufali|as seen/i.test(item.text));
  if (trustedBy && !trustedBy.hasLink) {
    signals.push(signal({
      id: "reviews-trusted-by-without-links",
      category: "reviewSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -6,
      title: "Trusted-by section has no proof links",
      shortExplanation: "Logos or trust claims should link to real sources or case studies.",
      evidence: trustedBy.text,
      selector: trustedBy.selector,
      confidence: 0.62,
      recommendation: "Verify whether the claimed customers or partners are real."
    }));
  }

  return signals;
}

function normalizeReviewText(text) {
  return String(text || "").replace(/\s+/g, " ").trim().toLowerCase();
}

function findRepeatedReviews(texts) {
  const seen = new Set();
  for (const text of texts) {
    if (seen.has(text)) return text;
    seen.add(text);
  }
  return "";
}
