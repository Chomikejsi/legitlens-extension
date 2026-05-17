import { signal } from "../core/signal.js";

export function analyzeUiSignals(snapshot) {
  const signals = [];
  const popupLike = snapshot.elements.filter((item) => /popup|modal|newsletter|cookie|overlay|drawer/i.test(`${item.className} ${item.id} ${item.text}`));
  const promoBanners = snapshot.elements.filter((item) => /promo|rabat|discount|wyprzeda|sale|black friday|tylko dziś/i.test(`${item.className} ${item.id} ${item.text}`));
  const hiddenLegalLinks = snapshot.links.filter((link) => /regulamin|privacy|prywatno|zwrot|return/i.test(link.text) && link.isVisuallyTiny);
  const externalButtons = snapshot.buttons.filter((button) => button.href && button.external);
  const urgencyElements = snapshot.elements.filter((item) => /ostatnia szansa|tylko teraz|zostały|limited|urgent/i.test(item.text));
  const trustBadges = snapshot.elements.filter((item) => /trusted|verified|secure|bezpieczne|certified/i.test(item.text));

  if (popupLike.length > 2) {
    signals.push(signal({
      id: "ui-many-popups",
      category: "uiSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -7,
      title: "Many popup/overlay-like elements",
      shortExplanation: "Aggressive overlays can distract users and hide important details.",
      evidence: popupLike.slice(0, 3).map((item) => item.text).join(" | "),
      selector: popupLike[0]?.selector,
      confidence: 0.62,
      recommendation: "Close overlays and verify legal/contact information manually."
    }));
  }

  if (promoBanners.length > 3) {
    signals.push(signal({
      id: "ui-many-promo-banners",
      category: "uiSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -7,
      title: "Many promotional banners",
      shortExplanation: "Heavy promotion density can be used to pressure quick purchases.",
      evidence: promoBanners.slice(0, 3).map((item) => item.text).join(" | "),
      selector: promoBanners[0]?.selector,
      confidence: 0.66,
      recommendation: "Do not rely on promotion banners; verify seller and policy details first."
    }));
  }

  if (hiddenLegalLinks.length) {
    signals.push(signal({
      id: "ui-hidden-legal-links",
      category: "uiSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -8,
      title: "Legal links look visually hidden or tiny",
      shortExplanation: "Important policies should be easy to find.",
      evidence: hiddenLegalLinks[0].text,
      selector: hiddenLegalLinks[0].selector,
      confidence: 0.68,
      recommendation: "Open the policy pages and verify they are complete."
    }));
  }

  if (externalButtons.length) {
    signals.push(signal({
      id: "ui-external-buttons",
      category: "uiSignals",
      type: "info",
      severity: "low",
      scoreImpact: -2,
      title: "Buttons point to external domains",
      shortExplanation: "Some primary-looking buttons navigate away from this domain.",
      evidence: externalButtons[0].href,
      selector: externalButtons[0].selector,
      confidence: 0.72,
      recommendation: "Check external destinations before logging in or paying."
    }));
  }

  if (urgencyElements.length) {
    signals.push(signal({
      id: "ui-urgency-elements",
      category: "uiSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -6,
      title: "Urgency UI elements detected",
      shortExplanation: "Urgency text is visible in the interface.",
      evidence: urgencyElements[0].text,
      selector: urgencyElements[0].selector,
      confidence: 0.7,
      recommendation: "Treat urgency as a reason to verify, not rush."
    }));
  }

  const unexplainedBadges = trustBadges.filter((badge) => !badge.hasLink);
  if (unexplainedBadges.length) {
    signals.push(signal({
      id: "ui-unverified-trust-badge",
      category: "uiSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -6,
      title: "Trust badge without proof",
      shortExplanation: "A badge says trusted/verified/secure but does not link to evidence.",
      evidence: unexplainedBadges[0].text,
      selector: unexplainedBadges[0].selector,
      confidence: 0.64,
      recommendation: "Do not trust badges unless they link to real verification."
    }));
  }

  return signals;
}
