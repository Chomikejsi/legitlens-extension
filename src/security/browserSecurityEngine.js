import { signal } from "../core/signal.js";
import { EXECUTABLE_EXTENSIONS } from "./registry.js";
import { hostnameOf, rootDomain } from "./urlTools.js";

export function analyzeBrowserSecurity(snapshot, context = {}) {
  const signals = [];
  const links = snapshot.links || [];
  const resources = snapshot.resources || [];
  const text = fold(`${snapshot.title || ""} ${snapshot.text || ""}`);
  const officialPlatform = context.platformContext?.officialPlatform || context.officialPlatform || "";
  const sensitive = (context.sensitiveCategories || []).some((item) => ["payment", "banking", "financial", "login", "crypto"].includes(item));
  const executableLinks = links.filter((link) => EXECUTABLE_EXTENSIONS.some((ext) => safePath(link.href).endsWith(ext)));
  const hiddenIframes = (snapshot.iframes || []).filter((frame) => /display:\s*none|hidden|opacity:\s*0|width:\s*0|height:\s*0/i.test(`${frame.selector || ""} ${frame.src || ""}`));
  const notificationPressure = /wlacz powiadomienia|zezwol na powiadomienia|allow notifications|turn on notifications/.test(text);
  const extensionInstall = /zainstaluj rozszerzenie|install extension|chrome web store|dodaj do chrome/.test(text);
  const walletTrap = /seed phrase|private key|recovery phrase|metamask|wallet connect|connect wallet|fraza odzyskiwania|klucz prywatny/.test(text);
  const autoDownloadHints = [...links, ...resources].filter((item) => /download|autodownload|installer|setup/i.test(`${item.text || ""} ${item.href || ""} ${item.url || ""}`));

  if (executableLinks.length) {
    const officialSameRootDownload = officialPlatform && !/GitHub/i.test(officialPlatform) && executableLinks.every((link) => sameRootOrKnownCdn(snapshot.hostname, link.href, officialPlatform));
    if (officialSameRootDownload) {
      signals.push(signal({
        id: "browser-official-download-caution",
        category: "browserSecuritySignals",
        type: "info",
        severity: "low",
        scoreImpact: 0,
        title: "Oficjalne pobranie programu",
        shortExplanation: "Na oficjalnej stronie producenta pobranie programu jest normalnym elementem strony.",
        evidence: executableLinks[0].href,
        selector: executableLinks[0].selector,
        confidence: 0.72,
        recommendation: "Sprawdz podpis lub wydawce instalatora po pobraniu.",
        layer: "technicalTrust"
      }));
    } else {
      const severity = officialPlatform === "GitHub" ? "medium" : "high";
      signals.push(browserRisk({
        id: "browser-executable-download",
        severity,
        scoreImpact: officialPlatform === "GitHub" ? -8 : -18,
        title: "Link prowadzi do pliku wykonywalnego",
        explanation: "Pliki instalacyjne moga byc bezpieczne, ale wymagaja sprawdzenia zrodla.",
        evidence: executableLinks[0].href,
        selector: executableLinks[0].selector,
        recommendation: "Nie uruchamiaj pobranego pliku, jesli nie ufasz autorowi i zrodlu."
      }));
    }
  }

  if (notificationPressure && !officialPlatform) {
    signals.push(browserRisk({
      id: "browser-notification-permission-pressure",
      severity: sensitive ? "medium" : "low",
      scoreImpact: sensitive ? -6 : -2,
      title: "Strona naciska na powiadomienia",
      explanation: "Prosby o powiadomienia bywaja naduzywane do spamu lub falszywych alertow.",
      evidence: "powiadomienia",
      recommendation: "Nie zezwalaj na powiadomienia, jesli strona ich realnie nie potrzebuje."
    }));
  }

  if (extensionInstall && !officialPlatform) {
    signals.push(browserRisk({
      id: "browser-extension-install-prompt",
      severity: "high",
      scoreImpact: -14,
      title: "Strona zacheca do instalacji rozszerzenia",
      explanation: "Instalowanie dodatkow z nieznanego zrodla moze narazic konto i przegladarke.",
      evidence: "install extension",
      recommendation: "Instaluj rozszerzenia tylko z oficjalnego sklepu i po sprawdzeniu wydawcy."
    }));
  }

  if (walletTrap) {
    signals.push(browserRisk({
      id: "browser-crypto-wallet-trap",
      severity: "critical",
      scoreImpact: -30,
      title: "Strona moze prosic o dane portfela",
      explanation: "Fraza odzyskiwania lub klucz prywatny nigdy nie powinny byc wpisywane na stronie.",
      evidence: "wallet/seed/private key wording",
      recommendation: "Nie wpisuj frazy odzyskiwania ani klucza prywatnego."
    }));
  }

  if (hiddenIframes.length && sensitive) {
    signals.push(browserRisk({
      id: "browser-hidden-iframe-sensitive-flow",
      severity: "medium",
      scoreImpact: -8,
      title: "Nietypowa ramka przy wrazliwym flow",
      explanation: "Ukryte ramki moga utrudniac ocene, dokad trafiaja dane.",
      evidence: hiddenIframes[0].src,
      selector: hiddenIframes[0].selector,
      recommendation: "Przed logowaniem lub platnoscia sprawdz koncowa domene."
    }));
  }

  if (autoDownloadHints.length && !officialPlatform && !executableLinks.length) {
    signals.push(browserRisk({
      id: "browser-download-heavy-page",
      severity: "low",
      scoreImpact: -3,
      title: "Strona mocno kieruje do pobierania",
      explanation: "Pobieranie z nieznanych stron wymaga sprawdzenia zrodla.",
      evidence: autoDownloadHints[0].href || autoDownloadHints[0].url || autoDownloadHints[0].text,
      recommendation: "Sprawdz zrodlo pliku i unikaj instalatorow z nieznanych domen."
    }));
  }

  return signals;
}

function browserRisk({ id, severity, scoreImpact, title, explanation, evidence, selector = "", recommendation }) {
  return signal({
    id,
    category: "browserSecuritySignals",
    type: severity === "critical" || severity === "high" ? "danger" : "warning",
    severity,
    scoreImpact,
    title,
    shortExplanation: explanation,
    evidence,
    selector,
    confidence: severity === "critical" ? 0.84 : severity === "high" ? 0.74 : 0.58,
    recommendation,
    layer: "technicalTrust"
  });
}

function safePath(value = "") {
  try {
    return new URL(value).pathname.toLowerCase();
  } catch {
    return String(value || "").toLowerCase();
  }
}

function sameRootOrKnownCdn(currentHost = "", href = "", platformName = "") {
  const targetHost = hostnameOf(href);
  if (!targetHost) return false;
  if (rootDomain(targetHost) === rootDomain(currentHost)) return true;
  if (/NVIDIA/i.test(platformName) && /(?:^|\.)nvidia\.(?:com|cn|eu)$/i.test(targetHost)) return true;
  if (/Epic Games/i.test(platformName) && /(?:^|\.)(epicgames\.com|epicgamescdn\.com)$/i.test(targetHost)) return true;
  if (/Microsoft/i.test(platformName) && /(?:^|\.)(microsoft\.com|windows\.com)$/i.test(targetHost)) return true;
  if (/Apple/i.test(platformName) && /(?:^|\.)(apple\.com|mzstatic\.com)$/i.test(targetHost)) return true;
  if (/Genesis/i.test(platformName) && /(?:^|\.)genesis-zone\.com$/i.test(targetHost)) return true;
  return false;
}

function fold(value = "") {
  return String(value)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}
