import { signal, hasAny } from "../core/signal.js";
import { isCommerceLike } from "../core/classifier.js";

export function analyzeCompanyTrustSignals(snapshot, context = {}) {
  const signals = [];
  const text = snapshot.text || "";
  const footerText = snapshot.footerText || "";
  const trustSources = buildTrustSources(snapshot);
  const linkedTrustText = (Array.isArray(snapshot.linkedTrustPages) ? snapshot.linkedTrustPages : [])
    .map((page) => `${page?.title || ""}\n${page?.text || ""}\n${page?.footerText || ""}`)
    .join("\n");
  const commerceLike = isCommerceLike(context.pageType);
  const portfolio = context.pageType?.type === "portfolio";
  const officialPlatformName = context.securityContext?.platformContext?.officialPlatform || "";
  const officialSensitiveOperator =
    context.securityContext?.bankingContext?.isOfficialBankingDomain || Boolean(officialPlatformName);
  const requiresCompanyLegal = commerceLike && !officialSensitiveOperator;

  const trustPageLinks = findLinks(snapshot, /kontakt|contact|pomoc|support|o\s+nas|about|firma|regulamin|terms|warunki|privacy|prywatno|zwrot|return|refund|reklamac|dostaw|shipping|delivery|impressum|legal/i);
  const checkedTrustPages = Array.isArray(snapshot.linkedTrustPages) ? snapshot.linkedTrustPages.filter((page) => page?.text) : [];
  const linkedPagesNote = checkedTrustPages.length
    ? `Checked trust pages: ${checkedTrustPages.map((page) => page.sourceLinkText || page.title || page.url).slice(0, 3).join(", ")}`
    : "No data found in checked trust pages.";

  const email = findInSources(trustSources, /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i);
  const phone = findInSources(trustSources, /(?:\+?\d[\s-]?){8,14}\d/);
  const nip = findInSources(trustSources, /\b(?:NIP|VAT ID|VAT|REGON|KRS)[:\s-]*[A-Z0-9 -]{8,22}/i);
  const address = findInSources(trustSources, /\b(?:ul\.|ulica|street|al\.|aleja|plac|os\.|osiedle)\s+[A-ZĄĆĘŁŃÓŚŹŻa-ząćęłńóśźż0-9 .-]{4,90}/i);

  if (email) {
    signals.push(trustPositive("company-email-found", "Email address is visible", "A visible email makes support and verification easier.", evidenceFor(email), 5));
  } else if (!officialSensitiveOperator) {
    const hasContactPath = trustPageLinks.some((link) => /kontakt|contact|pomoc|support|o\s+nas|about/i.test(`${link.text} ${link.href}`));
    signals.push(trustWarning(
      "company-email-missing",
      "No email address detected",
      hasContactPath ? "A contact/legal path exists, but no clear email address was found in checked content." : "The page does not expose a clear email address.",
      hasContactPath ? linkedPagesNote : "No email found",
      commerceLike && !hasContactPath ? "medium" : "low",
      commerceLike && !hasContactPath ? -8 : -3,
      portfolio ? "Portfolio pages should still provide a clear contact route, such as email, LinkedIn or GitHub." : "Look for a real support email before buying or sharing data."
    ));
  }

  if (phone) {
    signals.push(trustPositive("company-phone-found", "Phone number is visible", "A visible phone number is a useful trust signal.", evidenceFor(phone), 4));
  } else if (requiresCompanyLegal) {
    signals.push(trustWarning("company-phone-missing", "No phone number detected", "The page does not expose a clear phone number.", "No phone found", "low", -4, "Check whether another contact channel is available and responsive."));
  }

  if (address) {
    signals.push(trustPositive("company-address-found", "Physical address is visible", "A physical address makes the company easier to verify.", evidenceFor(address), 6));
  } else if (requiresCompanyLegal) {
    signals.push(trustWarning("company-address-missing", "No physical address detected", "No obvious company address was found on the scanned page.", "No address found", "medium", -7, "Verify the seller identity before buying."));
  }

  if (nip) {
    signals.push(trustPositive("company-tax-id-found", "Company identifier detected", "A tax/company identifier can help verify the business.", evidenceFor(nip), 8));
  } else if (requiresCompanyLegal) {
    const hasLegalPath = trustPageLinks.some((link) => /regulamin|terms|warunki|firma|impressum|legal|kontakt|contact/i.test(`${link.text} ${link.href}`));
    signals.push(trustWarning(
      "company-tax-id-missing",
      "No NIP/VAT/REGON detected",
      hasLegalPath ? "Legal/company pages were checked, but no clear registration identifier was found." : "No clear company registration identifier was found.",
      hasLegalPath ? linkedPagesNote : "No identifier found",
      hasLegalPath ? "low" : "medium",
      hasLegalPath ? -4 : -8,
      "For stores, check whether the company registration details are available in the footer or legal pages."
    ));
  }

  const legalLinks = findLinks(snapshot, /regulamin|terms|warunki/i);
  const privacyLinks = findLinks(snapshot, /privacy|prywatno/i);
  const returnLinks = findLinks(snapshot, /zwrot|return|refund|reklamac/i);
  const deliveryLinks = findLinks(snapshot, /dostaw|shipping|delivery|wysy/i);
  const contactLinks = findLinks(snapshot, /kontakt|contact|pomoc|support|centrum\s+pomocy|spytaj|bezpieczenstwo|security/i);

  addPolicySignal(signals, legalLinks, "company-terms", "Terms/regulations page", "regulamin or terms", { required: requiresCompanyLegal });
  addPolicySignal(signals, privacyLinks, "company-privacy", "Privacy policy", "privacy policy", { required: (commerceLike || snapshot.forms.length > 0) && !officialSensitiveOperator });
  addPolicySignal(signals, returnLinks, "company-returns", "Return/refund policy", "return policy", { required: requiresCompanyLegal });
  addPolicySignal(signals, deliveryLinks, "company-delivery", "Delivery information", "delivery information", { required: requiresCompanyLegal });

  const disclosure = buildCustomerDisclosure({
    snapshot,
    footerText,
    linkedTrustText,
    email,
    phone,
    address,
    nip,
    legalLinks,
    privacyLinks,
    returnLinks,
    deliveryLinks,
    contactLinks
  });
  addCustomerDisclosureSignal(signals, disclosure, { requiresCompanyLegal, commerceLike, officialPlatformName });

  if (hasAny(`${footerText}\n${linkedTrustText}`, ["nip", "regon", "vat", "krs", "kontakt", "privacy", "prywat", "regulamin", "zwrot", "dostaw"])) {
    signals.push(signal({
      id: "company-footer-details",
      category: "companyTrustSignals",
      type: "positive",
      severity: "medium",
      scoreImpact: 6,
      title: "Footer contains trust details",
      shortExplanation: checkedTrustPages.length ? "Legal or contact information is available through footer/legal pages." : "The footer appears to contain legal or contact information.",
      evidence: checkedTrustPages.length ? linkedPagesNote : footerText.slice(0, 180),
      selector: "footer",
      confidence: 0.76,
      recommendation: "Still verify that the details are complete and consistent."
    }));
  } else if (requiresCompanyLegal && !trustPageLinks.length) {
    signals.push(trustWarning("company-footer-details-missing", "Footer has weak company details", "Legal/contact information is not obvious in the footer.", footerText.slice(0, 120), "medium", -7, "A trustworthy store should make company details easy to find."));
  } else if (portfolio && /github|linkedin|projekty|projects/i.test(text)) {
    signals.push(signal({
      id: "portfolio-identity-links",
      category: "companyTrustSignals",
      type: "positive",
      severity: "low",
      scoreImpact: 5,
      title: "Portfolio identity signals detected",
      shortExplanation: "The page appears to include personal/portfolio identity signals.",
      evidence: "GitHub/LinkedIn/project-related text detected",
      confidence: 0.72,
      recommendation: "For a portfolio, verify external profile links rather than company registration data."
    }));
  }

  return signals;
}

function buildTrustSources(snapshot) {
  const sources = [
    { label: "aktualna strona", text: snapshot.text || "", selector: "" },
    { label: "stopka", text: snapshot.footerText || "", selector: "footer" }
  ];
  for (const page of Array.isArray(snapshot.linkedTrustPages) ? snapshot.linkedTrustPages : []) {
    if (!page?.text) continue;
    sources.push({
      label: page.sourceLinkText || page.title || page.url || "podstrona",
      text: `${page.title || ""}\n${page.text || ""}\n${page.footerText || ""}`,
      selector: ""
    });
  }
  return sources;
}

function findInSources(sources, regex) {
  for (const source of sources) {
    const match = String(source.text || "").match(regex);
    if (match?.[0]) return { value: match[0], source: source.label, selector: source.selector || "" };
  }
  return null;
}

function evidenceFor(match) {
  if (!match) return "";
  return match.source && match.source !== "aktualna strona" ? `${match.value} (${match.source})` : match.value;
}

function findLinks(snapshot, regex) {
  return snapshot.links.filter((link) => regex.test(`${link.text} ${link.href}`));
}

function addPolicySignal(signals, links, id, label, expected, options = {}) {
  if (links.length) {
    signals.push(signal({
      id: `${id}-found`,
      category: "companyTrustSignals",
      type: "positive",
      severity: "medium",
      scoreImpact: 5,
      title: `${label} found`,
      shortExplanation: `A link related to ${expected} is present.`,
      evidence: links[0].text || links[0].href,
      selector: links[0].selector,
      confidence: 0.78,
      recommendation: "Open it and check whether it contains real, complete information."
    }));
  } else if (options.required) {
    signals.push(trustWarning(`${id}-missing`, `${label} not found`, `No obvious ${expected} link was detected.`, `Missing ${expected}`, "medium", -7, `Find ${expected} before buying or sharing data.`));
  }
}

function buildCustomerDisclosure({ snapshot, footerText, linkedTrustText, email, phone, address, nip, legalLinks, privacyLinks, returnLinks, deliveryLinks, contactLinks }) {
  const linkText = (snapshot.links || []).map((link) => `${link.text || ""} ${link.href || ""}`).join("\n");
  const source = `${footerText}\n${linkedTrustText}\n${linkText}`;
  const checks = [
    { key: "terms", label: "regulamin", found: legalLinks.length || /regulamin|terms|warunki\s+(uslug|korzystania|sprzedazy)/i.test(source) },
    { key: "privacy", label: "polityka prywatnosci", found: privacyLinks.length || /privacy|prywatno|cookies|rodo|gdpr/i.test(source) },
    { key: "returns", label: "zwroty/reklamacje", found: returnLinks.length || /zwrot|return|refund|reklamac|odstapienie/i.test(source) },
    { key: "delivery", label: "dostawa/wysylka", found: deliveryLinks.length || /dostaw|wysyl|shipping|delivery|kurier|odbior/i.test(source) },
    { key: "contact", label: "kontakt/pomoc", found: contactLinks.length || Boolean(email || phone || address) || /kontakt|contact|centrum\s+pomocy|support|spytaj|pomoc/i.test(source) },
    { key: "company", label: "dane firmy", found: Boolean(nip || address) || /nip|regon|krs|vat|sp\.\s*z\s*o\.o|s\.a\.|dzialalnosc/i.test(source) },
    { key: "safety", label: "bezpieczenstwo", found: /bezpieczenstwo|security|zglos|report|produktow\s+niebezpiecznych|akt\s+o\s+uslugach\s+cyfrowych/i.test(source) }
  ];
  return {
    found: checks.filter((item) => item.found),
    missing: checks.filter((item) => !item.found),
    evidence: "Visible footer/legal links and checked policy pages"
  };
}

function addCustomerDisclosureSignal(signals, disclosure, { requiresCompanyLegal, commerceLike, officialPlatformName }) {
  const foundLabels = disclosure.found.map((item) => item.label);
  const missingLabels = disclosure.missing.map((item) => item.label);
  const strongEnough = foundLabels.length >= (officialPlatformName ? 3 : 4);

  if (strongEnough) {
    signals.push(signal({
      id: "company-customer-disclosure-strong",
      category: "companyTrustSignals",
      type: "positive",
      severity: "medium",
      scoreImpact: officialPlatformName ? 4 : 6,
      title: "Customer information is easy to verify",
      shortExplanation: "Footer or legal pages expose key customer information instead of hiding it.",
      evidence: `Found: ${foundLabels.slice(0, 6).join(", ")}. ${disclosure.evidence}.`,
      selector: "footer",
      confidence: 0.8,
      recommendation: "Use these visible policy links to verify details before purchase or account actions."
    }));
    return;
  }

  if (requiresCompanyLegal || (commerceLike && !officialPlatformName)) {
    signals.push(trustWarning(
      "company-customer-disclosure-weak",
      "Customer information is incomplete",
      "The scan did not find enough customer-facing policy/contact information in the footer or checked legal pages.",
      `Missing: ${missingLabels.slice(0, 5).join(", ") || "core customer information"}`,
      "medium",
      -9,
      "Do not buy until contact, terms, privacy, returns and delivery information are clear."
    ));
  }
}

function trustPositive(id, title, explanation, evidence, scoreImpact) {
  return signal({
    id,
    category: "companyTrustSignals",
    type: "positive",
    severity: "medium",
    scoreImpact,
    title,
    shortExplanation: explanation,
    evidence,
    confidence: 0.8,
    recommendation: "Check whether this detail matches the legal identity of the business."
  });
}

function trustWarning(id, title, explanation, evidence, severity, scoreImpact, recommendation) {
  return signal({
    id,
    category: "companyTrustSignals",
    type: "warning",
    severity,
    scoreImpact,
    title,
    shortExplanation: explanation,
    evidence,
    confidence: 0.72,
    recommendation
  });
}
