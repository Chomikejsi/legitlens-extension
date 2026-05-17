const MASKS = {
  email: "[EMAIL]",
  phone: "[PHONE]",
  pesel: "[PESEL]",
  card: "[CARD_NUMBER]",
  blik: "[BLIK_CODE]",
  cvv: "[CVV]",
  password: "[PASSWORD]",
  token: "[TOKEN]"
};

export function sanitizeText(value = "") {
  let text = String(value || "");

  text = text.replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, MASKS.email);
  text = text.replace(/\b\d{11}\b/g, MASKS.pesel);
  text = text.replace(/\b(?:blik|kod\s+blik|kod)[:\s-]*\d{6}\b/gi, (match) => match.replace(/\d{6}/, MASKS.blik));
  text = text.replace(/\b(?:cvv|cvc|security\s+code)[:\s-]*\d{3,4}\b/gi, (match) => match.replace(/\d{3,4}/, MASKS.cvv));
  text = text.replace(/\b(?:\d[ -]?){13,19}\b/g, (match) => {
    const digits = match.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19) return MASKS.card;
    return match;
  });
  text = text.replace(/\b(?:\+?48[\s-]?)?(?:\d[\s-]?){9}\b/g, (match) => {
    const digits = match.replace(/\D/g, "");
    if (digits.length === 9 || (digits.length === 11 && digits.startsWith("48"))) return MASKS.phone;
    return match;
  });
  text = text.replace(/\b(?:haslo|hasło|password|passwd|pass)[:=\s]+[^\s<]{3,80}/gi, (match) => {
    const separator = match.match(/[:=\s]+/)?.[0] || " ";
    return `${match.split(separator)[0]}${separator}${MASKS.password}`;
  });
  text = text.replace(/\b(?:token|access_token|auth|session|secret)[:=\s]+[A-Za-z0-9._~+/=-]{12,}\b/g, (match) => {
    const separator = match.match(/[:=\s]+/)?.[0] || " ";
    return `${match.split(separator)[0]}${separator}${MASKS.token}`;
  });

  return text;
}

export function sanitizeUrl(value = "") {
  try {
    const url = new URL(String(value || ""));
    for (const key of [...url.searchParams.keys()]) {
      if (/(email|mail|phone|tel|pesel|card|cvv|cvc|blik|sms|code|token|auth|password|haslo|session)/i.test(key)) {
        url.searchParams.set(key, "[REDACTED]");
      }
    }
    return sanitizeText(url.toString());
  } catch {
    return sanitizeText(value);
  }
}

export function sanitizeSnapshotForAi(snapshot = {}) {
  const safeLinks = (snapshot.links || []).slice(0, 120).map((link) => ({
    text: sanitizeText(link.text || "").slice(0, 160),
    href: sanitizeUrl(link.href || ""),
    hostname: sanitizeText(link.hostname || ""),
    external: Boolean(link.external),
    selector: link.selector || ""
  }));

  const safeButtons = (snapshot.buttons || []).slice(0, 80).map((button) => ({
    text: sanitizeText(button.text || "").slice(0, 120),
    href: sanitizeUrl(button.href || ""),
    hostname: sanitizeText(button.hostname || ""),
    external: Boolean(button.external),
    selector: button.selector || ""
  }));

  const safeForms = (snapshot.forms || []).slice(0, 40).map((form) => ({
    action: sanitizeUrl(form.action || ""),
    method: form.method || "get",
    selector: form.selector || "",
    isHttpsAction: Boolean(form.isHttpsAction),
    isSensitive: Boolean(form.isSensitive),
    nearbyText: sanitizeText(form.nearbyText || "").slice(0, 300),
    fields: (form.fields || []).slice(0, 40).map((field) => ({
      type: field.type === "password" ? "password" : sanitizeText(field.type || ""),
      name: field.type === "password" ? "[PASSWORD_FIELD]" : sanitizeText(field.name || "").slice(0, 80),
      label: field.type === "password" ? "[PASSWORD_FIELD]" : sanitizeText(field.label || "").slice(0, 120)
    }))
  }));

  return {
    url: sanitizeUrl(snapshot.url || ""),
    protocol: snapshot.protocol || "",
    hostname: sanitizeText(snapshot.hostname || ""),
    title: sanitizeText(snapshot.title || "").slice(0, 180),
    text: sanitizeText(snapshot.text || "").slice(0, 12000),
    footerText: sanitizeText(snapshot.footerText || "").slice(0, 4000),
    links: safeLinks,
    buttons: safeButtons,
    forms: safeForms,
    elements: (snapshot.elements || []).slice(0, 160).map((element) => ({
      text: sanitizeText(element.text || "").slice(0, 220),
      className: sanitizeText(element.className || "").slice(0, 120),
      id: sanitizeText(element.id || "").slice(0, 80),
      selector: element.selector || "",
      hasLink: Boolean(element.hasLink)
    }))
  };
}
