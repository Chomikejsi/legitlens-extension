import { signal } from "../core/signal.js";

export function analyzeVisualTrust(snapshot, context = {}) {
  const signals = [];
  const elements = snapshot.elements || [];
  const text = fold(`${snapshot.title || ""} ${snapshot.text || ""}`);
  const sensitive = (context.sensitiveCategories || []).some((item) => ["payment", "banking", "financial", "login"].includes(item)) || ["checkout", "login"].includes(context.pageType?.type);
  const popups = elements.filter((item) => /popup|modal|overlay|dialog|newsletter|exit-intent|interstitial/i.test(`${item.className || ""} ${item.id || ""}`));
  const fakeAlerts = elements.filter((item) =>
    /alert|warning|secure|verified|trusted|antivirus|system/i.test(`${item.className || ""} ${item.id || ""} ${item.text || ""}`) &&
    /potwierdz|zweryfikuj|verify now|wirus|antivirus|konto zostanie|konto wygasa|platnosc odrzucona|payment failed|secure checkout|security warning/i.test(`${item.text || ""}`)
  );
  const qrEmphasis = elements.filter((item) => /qr|qrcode|kod qr/i.test(`${item.className || ""} ${item.id || ""} ${item.text || ""}`));
  const paymentButtons = (snapshot.buttons || []).filter((item) => /zaplac|zapłać|pay|blik|karta|checkout|opłać|oplac/i.test(item.text || ""));

  if (popups.length >= 4) {
    signals.push(visualWarning({
      id: "visual-many-overlays",
      title: "Dużo nakładek na stronie",
      explanation: "Wiele popupów może utrudniać spokojną ocenę strony.",
      evidence: `${popups.length} elementów typu popup/modal`,
      severity: sensitive ? "medium" : "low",
      scoreImpact: sensitive ? -6 : -2,
      recommendation: "Zamknij nakładki i sprawdź adres, regulamin oraz kontakt bez pośpiechu."
    }));
  }

  if (fakeAlerts.length && sensitive) {
    signals.push(visualWarning({
      id: "visual-fake-alert-style",
      title: "Alert wygląda podejrzanie",
      explanation: "Strona używa komunikatu bezpieczeństwa lub weryfikacji w pobliżu wrażliwego flow.",
      evidence: fakeAlerts[0].text || "alert/security wording",
      selector: fakeAlerts[0].selector,
      severity: "high",
      scoreImpact: -12,
      recommendation: "Nie wpisuj danych, jeśli alert prowadzi do logowania lub płatności poza oficjalną usługą."
    }));
  }

  if (qrEmphasis.length && /platn|payment|blik|crypto|wallet|logowanie|login/.test(text)) {
    signals.push(visualWarning({
      id: "visual-qr-payment-emphasis",
      title: "Mocno eksponowany kod QR",
      explanation: "Kod QR przy płatności lub logowaniu wymaga dodatkowej ostrożności.",
      evidence: qrEmphasis[0].text || "QR",
      selector: qrEmphasis[0].selector,
      severity: sensitive ? "medium" : "low",
      scoreImpact: sensitive ? -7 : -2,
      recommendation: "Sprawdź, dokąd prowadzi QR, zanim zeskanujesz go telefonem."
    }));
  }

  if (paymentButtons.length >= 3 && !context.bankingContext?.isOfficialBankingDomain) {
    signals.push(visualWarning({
      id: "visual-many-payment-buttons",
      title: "Wiele przycisków płatności",
      explanation: "Duża liczba przycisków płatności może utrudniać ocenę właściwego flow.",
      evidence: paymentButtons.slice(0, 3).map((item) => item.text).join(", "),
      selector: paymentButtons[0]?.selector || "",
      severity: sensitive ? "medium" : "low",
      scoreImpact: sensitive ? -6 : -1,
      recommendation: "Przed płatnością sprawdź, czy końcowy adres należy do znanego operatora."
    }));
  }

  return signals;
}

function visualWarning({ id, title, explanation, evidence, selector = "", severity, scoreImpact, recommendation }) {
  return signal({
    id,
    category: "visualTrustSignals",
    type: severity === "high" ? "danger" : "warning",
    severity,
    scoreImpact,
    title,
    shortExplanation: explanation,
    evidence,
    selector,
    confidence: severity === "high" ? 0.72 : 0.58,
    recommendation,
    layer: "visualTrust"
  });
}

function fold(value = "") {
  return String(value)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}
