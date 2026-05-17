import { signal } from "../core/signal.js";
import { PLATFORM_REGISTRY } from "./registry.js";
import { isOfficialHost, normalizeHost } from "./urlTools.js";

export function analyzePlatformRules(snapshot, securityContext = {}) {
  const signals = [];
  const hostname = normalizeHost(snapshot.hostname);
  const platform = PLATFORM_REGISTRY.find((item) => isOfficialHost(hostname, item.domains));
  const text = String(snapshot.text || "").toLowerCase();
  const foldedText = fold(`${snapshot.text || ""} ${(snapshot.links || []).map((link) => `${link.text || ""} ${link.href || ""}`).join(" ")}`);

  if (platform) {
    signals.push(signal({
      id: `platform-official-${platform.name.toLowerCase().replace(/\s+/g, "-")}`,
      category: "platformSignals",
      type: "positive",
      severity: "medium",
      scoreImpact: 10,
      title: `${platform.name} official domain`,
      shortExplanation: "The current host matches an official platform allowlist entry.",
      evidence: hostname,
      confidence: 0.96,
      recommendation: "Still evaluate user-generated links, downloads and checkout links separately.",
      whyItMatters: "Large platforms can be legitimate while user content on them still contains risky links.",
      layer: "domainTrust"
    }));
  }

  if (platform?.name === "YouTube" && /giveaway|airdrop|crypto|free money|whatsapp|telegram|seed phrase/i.test(text)) {
    signals.push(signal({
      id: "platform-youtube-scam-content",
      category: "platformSignals",
      type: "warning",
      severity: "high",
      scoreImpact: -16,
      title: "YouTube page contains scam-like content",
      shortExplanation: "The official YouTube domain is trusted, but the page content mentions patterns common in giveaways or crypto scams.",
      evidence: "giveaway/crypto/social contact wording",
      confidence: 0.68,
      recommendation: "Do not trust external links or wallet/payment instructions from the description/comments.",
      whyItMatters: "Official platforms host user-generated content, and scammers abuse descriptions and comments.",
      layer: "contentRisk"
    }));
  }

  if (platform?.name === "GitHub" && (snapshot.links || []).some((link) => /\.(exe|msi|apk|scr|bat|cmd|zip|rar)(?:$|\?)/i.test(link.href))) {
    signals.push(signal({
      id: "platform-github-release-download-risk",
      category: "platformSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -9,
      title: "GitHub page links to downloadable artifacts",
      shortExplanation: "GitHub itself is official, but repository releases/downloads should be judged by project trust.",
      evidence: "release/download link detected",
      confidence: 0.72,
      recommendation: "Verify repository owner, stars, release history and checksums before running downloads.",
      whyItMatters: "Malware can be distributed through legitimate hosting platforms.",
      layer: "linkRisk"
    }));
  }

  if (platform?.marketplaceCaution) {
    signals.push(signal({
      id: "platform-private-marketplace-caution",
      category: "platformSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -2,
      title: "Marketplace/private seller caution",
      shortExplanation: "The domain is official, but offers, messages and seller behavior still need separate verification.",
      evidence: `${platform.name} official marketplace`,
      confidence: 0.78,
      recommendation: "Keep payment and messages inside the platform. Do not send BLIK codes, direct transfers or courier fees outside the platform rules.",
      whyItMatters: "Scammers often abuse real marketplaces by moving buyers to private payments or external conversations.",
      layer: "contentRisk"
    }));
  }

  if (platform?.marketplaceCaution && /poza\s+(allegro|olx|vinted|platforma|platforme|serwisem)|outside\s+(the\s+)?platform|przelew\s+bezposredni|blik\s+na\s+telefon|podaj\s+kod\s+blik|wyslij\s+kod\s+blik|doplat[ay]\s+kurier|oplac\s+kuriera|kontakt\s+poza|dogadamy\s+poza|whatsapp|telegram/.test(foldedText)) {
    signals.push(signal({
      id: platform.name === "Allegro" ? "platform-allegro-outside-payment" : "platform-marketplace-outside-payment",
      category: "platformSignals",
      type: "danger",
      severity: "critical",
      scoreImpact: -26,
      title: "Marketplace payment may be moved outside platform",
      shortExplanation: "The page text suggests paying or contacting outside the marketplace.",
      evidence: "outside-platform payment/contact wording",
      confidence: 0.74,
      recommendation: "Keep payment and messages inside the marketplace. Do not send BLIK codes or direct transfers to private sellers.",
      whyItMatters: "Moving payment outside a marketplace removes buyer protection.",
      layer: "linkRisk"
    }));
  }

  return {
    signals,
    platformContext: {
      officialPlatform: platform?.name || "",
      platformTrust: platform ? 96 : 55
    }
  };
}

function fold(value = "") {
  return String(value)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}
