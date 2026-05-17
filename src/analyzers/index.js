import { analyzeTechnicalSignals } from "./technical.js";
import { analyzeCompanyTrustSignals } from "./companyTrust.js";
import { analyzeEcommerceSignals } from "./ecommerce.js";
import { analyzeContentSignals } from "./content.js";
import { analyzeUiSignals } from "./ui.js";
import { analyzeReviewSignals } from "./reviews.js";
import { analyzeFormSignals } from "./forms.js";
import { uniqueById } from "../core/signal.js";
import { classifyPage } from "../core/classifier.js";
import { analyzeAiContext } from "../core/aiContextEngine.js";
import { protectFalsePositives } from "../core/falsePositiveProtector.js";
import { runSecurityAnalyzers } from "../security/index.js";

export function runAnalyzers(snapshot) {
  const normalizedSnapshot = normalizeSnapshot(snapshot);
  const pageType = classifyPage(normalizedSnapshot);
  const security = runSecurityAnalyzers(normalizedSnapshot, pageType);
  const context = { pageType, securityContext: security.securityContext };
  const aiContext = runAiContext(normalizedSnapshot, context);
  const result = {
    pageType,
    aiContext: aiContext.aiContext,
    securityContext: security.securityContext,
    domainSecuritySignals: uniqueById(security.domainSecuritySignals),
    connectionSecuritySignals: uniqueById(security.connectionSecuritySignals),
    sensitiveFormSecuritySignals: uniqueById(security.sensitiveFormSecuritySignals),
    linkRiskSignals: uniqueById(security.linkRiskSignals),
    platformSignals: uniqueById(security.platformSignals),
    polishScamSignals: uniqueById(security.polishScamSignals),
    reputationSignals: uniqueById(security.reputationSignals),
    socialEngineeringSignals: uniqueById(security.socialEngineeringSignals),
    visualTrustSignals: uniqueById(security.visualTrustSignals),
    browserSecuritySignals: uniqueById(security.browserSecuritySignals),
    aiContextSignals: uniqueById(aiContext.signals),
    technicalSignals: runSafe("technicalSignals", () => analyzeTechnicalSignals(normalizedSnapshot, context)),
    companyTrustSignals: runSafe("companyTrustSignals", () => analyzeCompanyTrustSignals(normalizedSnapshot, context)),
    ecommerceSignals: runSafe("ecommerceSignals", () => analyzeEcommerceSignals(normalizedSnapshot, context)),
    contentSignals: runSafe("contentSignals", () => analyzeContentSignals(normalizedSnapshot, context)),
    uiSignals: runSafe("uiSignals", () => analyzeUiSignals(normalizedSnapshot, context)),
    reviewSignals: runSafe("reviewSignals", () => analyzeReviewSignals(normalizedSnapshot, context)),
    formSignals: runSafe("formSignals", () => analyzeFormSignals(normalizedSnapshot, context))
  };
  return protectFalsePositives(result, normalizedSnapshot);
}

function runAiContext(snapshot, context) {
  try {
    return analyzeAiContext(snapshot, context);
  } catch (error) {
    return {
      aiContext: {
        type: context.pageType?.type || "generic",
        label: context.pageType?.label || "General website",
        confidence: 0.45,
        reasons: ["context engine fallback"],
        scores: {},
        sanitizedPreview: ""
      },
      signals: [{
        id: "ai-context-analysis-error",
        category: "aiContextSignals",
        type: "info",
        severity: "low",
        scoreImpact: 0,
        title: "AI context engine skipped part of the page",
        shortExplanation: "The local context engine hit an unusual page structure and used the basic classifier instead.",
        evidence: error?.message || "Unknown context error",
        selector: "",
        confidence: 0.5,
        recommendation: "Use the score, but manually verify the page type if it looks wrong."
      }]
    };
  }
}

function runSafe(category, analyzer) {
  try {
    return uniqueById(analyzer());
  } catch (error) {
    return [{
      id: `${category}-analysis-error`,
      category,
      type: "info",
      severity: "low",
      scoreImpact: 0,
      title: "Analyzer skipped part of the page",
      shortExplanation: "This module hit an unusual page structure and skipped that part instead of failing the scan.",
      evidence: error?.message || "Unknown analyzer error",
      selector: "",
      confidence: 0.5,
      recommendation: "Scan result is still useful, but manually verify this area of the page."
    }];
  }
}

function normalizeSnapshot(snapshot = {}) {
  return {
    url: snapshot.url || "https://unknown.local/",
    protocol: snapshot.protocol || safeProtocol(snapshot.url),
    hostname: snapshot.hostname || safeHostname(snapshot.url),
    title: snapshot.title || "",
    text: snapshot.text || "",
    footerText: snapshot.footerText || "",
    links: Array.isArray(snapshot.links) ? snapshot.links : [],
    buttons: Array.isArray(snapshot.buttons) ? snapshot.buttons : [],
    forms: Array.isArray(snapshot.forms) ? snapshot.forms : [],
    iframes: Array.isArray(snapshot.iframes) ? snapshot.iframes : [],
    elements: Array.isArray(snapshot.elements) ? snapshot.elements : [],
    paragraphs: Array.isArray(snapshot.paragraphs) ? snapshot.paragraphs : [],
    images: Array.isArray(snapshot.images) ? snapshot.images : [],
    meta: Array.isArray(snapshot.meta) ? snapshot.meta : [],
    resources: Array.isArray(snapshot.resources) ? snapshot.resources : [],
    linkedTrustPages: Array.isArray(snapshot.linkedTrustPages) ? snapshot.linkedTrustPages : [],
    domainIntel: snapshot.domainIntel || null,
    collectedAt: snapshot.collectedAt || new Date().toISOString(),
    origin: snapshot.origin || ""
  };
}

function safeProtocol(value = "") {
  try {
    return new URL(value).protocol;
  } catch {
    return "https:";
  }
}

function safeHostname(value = "") {
  try {
    return new URL(value).hostname;
  } catch {
    return "unknown.local";
  }
}
