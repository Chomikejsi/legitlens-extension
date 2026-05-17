import { signal } from "../core/signal.js";

export function analyzeDomainReputation(snapshot, context = {}) {
  const signals = [];
  const text = fold(`${snapshot.title || ""} ${snapshot.text || ""} ${snapshot.footerText || ""}`);
  const linkText = fold((snapshot.links || []).map((item) => `${item.text || ""} ${item.href || ""}`).join(" "));
  const intel = snapshot.domainIntel;
  const official = Boolean(context.bankingContext?.isOfficialBankingDomain || context.platformContext?.officialPlatform || context.officialPlatform);
  const sensitive = (context.sensitiveCategories || []).some((item) => ["banking", "financial", "payment", "login", "crypto", "government"].includes(item));
  const commerce = ["ecommerce", "checkout", "business"].includes(context.pageType?.type);
  const hasSeoBasics = hasCanonical(snapshot) || hasMeta(snapshot, /description|og:title|og:site_name|twitter:title/i);
  const hasStructuredData = (snapshot.elements || []).some((item) => /application\/ld\+json|schema\.org/i.test(`${item.text || ""} ${item.className || ""} ${item.id || ""}`)) ||
    (snapshot.resources || []).some((item) => /schema|structured|json-ld/i.test(`${item.url || ""} ${item.type || ""}`));
  const hasTrustPages = /(regulamin|terms|warunki|privacy|prywatno|zwrot|return|dostaw|shipping|kontakt|contact|pomoc|support)/.test(linkText);
  const hasCompanyMarkers = /(nip|regon|krs|vat|sp\.\s*z\s*o\.o|s\.a\.|dzialalnosc|ul\.|kontakt|e-mail|email|\+48)/.test(text);
  const internalLinks = (snapshot.links || []).filter((item) => !item.external).length;
  const socialLinks = (snapshot.links || []).filter((item) => /facebook|instagram|linkedin|youtube|tiktok|x\.com|twitter/i.test(item.href || "")).length;

  if (hasSeoBasics) {
    signals.push(repPositive("domain-reputation-seo-basics", "Strona ma podstawowe metadane", "Widać podstawowe elementy porządnej publikacji lub sklepu.", "meta/canonical", 3, "reputationTrust"));
  }

  if (hasStructuredData) {
    signals.push(repPositive("domain-reputation-structured-data", "Strona używa danych strukturalnych", "Dane strukturalne pomagają uporządkować informacje o stronie.", "structured data", 2, "reputationTrust"));
  }

  if (internalLinks >= 8) {
    signals.push(repPositive("domain-reputation-site-depth", "Strona ma widoczną strukturę", "Wiele wewnętrznych podstron zwykle ułatwia weryfikację firmy lub treści.", `${internalLinks} linków wewnętrznych`, 3, "reputationTrust"));
  }

  if (hasTrustPages && (commerce || sensitive)) {
    signals.push(repPositive("domain-reputation-trust-pages", "Są linki do ważnych informacji", "Widać linki do kontaktu, regulaminu, prywatności, dostawy lub zwrotów.", "linki zaufania", 5, "reputationTrust"));
  }

  if (hasCompanyMarkers && commerce) {
    signals.push(repPositive("domain-reputation-company-markers", "Widać dane firmy lub kontakt", "Strona pokazuje ślady danych firmy, kontaktu albo identyfikatorów.", "dane firmy/kontakt", 5, "reputationTrust"));
  }

  if (socialLinks && !sensitive) {
    signals.push(repPositive("domain-reputation-social-links", "Są linki społecznościowe", "Widoczne profile społecznościowe mogą pomóc sprawdzić wiarygodność poza stroną.", `${socialLinks} linków`, 2, "reputationTrust"));
  }

  if (intel?.checked && Number.isFinite(intel.ageDays)) {
    if (!official && intel.ageDays < 30 && (commerce || sensitive)) {
      signals.push(repWarning(
        "domain-reputation-fresh-sensitive-domain",
        "Domena jest bardzo świeża",
        "Nowa domena nie oznacza automatycznie oszustwa, ale przy płatności lub logowaniu wymaga ostrożności.",
        `${intel.rootDomain}: ${intel.ageDays} dni`,
        sensitive ? "high" : "medium",
        sensitive ? -12 : -7,
        "Przed płatnością sprawdź firmę i opinie poza tą stroną."
      ));
    } else if (intel.ageDays > 365) {
      signals.push(repPositive("domain-reputation-established", "Domena istnieje od dawna", "Starsza domena jest łatwiejsza do zweryfikowania w historii internetu.", `${intel.rootDomain}: około ${Math.floor(intel.ageDays / 365)} lat`, official ? 5 : 3, "domainTrust"));
    }
  }

  if (!official && commerce && !hasTrustPages && !hasCompanyMarkers) {
    signals.push(repWarning(
      "domain-reputation-weak-business-trace",
      "Mało danych do weryfikacji firmy",
      "Nie znaleziono wyraźnych linków prawnych ani danych firmy w widocznej części strony.",
      "brak mocnych śladów firmy",
      "medium",
      -7,
      "Przed zakupem sprawdź regulamin, zwroty, kontakt i dane sprzedawcy."
    ));
  }

  return signals;
}

function repPositive(id, title, explanation, evidence, scoreImpact, layer) {
  return signal({
    id,
    category: "reputationSignals",
    type: "positive",
    severity: "low",
    scoreImpact,
    title,
    shortExplanation: explanation,
    evidence,
    confidence: 0.68,
    recommendation: "Używaj tego jako wsparcia, nie jako jedynego dowodu bezpieczeństwa.",
    layer
  });
}

function repWarning(id, title, explanation, evidence, severity, scoreImpact, recommendation) {
  return signal({
    id,
    category: "reputationSignals",
    type: "warning",
    severity,
    scoreImpact,
    title,
    shortExplanation: explanation,
    evidence,
    confidence: 0.66,
    recommendation,
    layer: "reputationTrust"
  });
}

function hasCanonical(snapshot) {
  return (snapshot.links || []).some((item) => /rel=["']?canonical/i.test(`${item.text || ""} ${item.href || ""}`)) ||
    (snapshot.meta || []).some((item) => /canonical/i.test(`${item.name || ""} ${item.content || ""}`));
}

function hasMeta(snapshot, regex) {
  return (snapshot.meta || []).some((item) => regex.test(`${item.name || ""} ${item.content || ""}`));
}

function fold(value = "") {
  return String(value)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}
