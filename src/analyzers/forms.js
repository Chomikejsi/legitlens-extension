import { signal } from "../core/signal.js";
import { isIdentitySensitive } from "../core/classifier.js";

const SENSITIVE_NAMES = /password|passwd|card|cc-|credit|cvv|cvc|pesel|ssn|document|dowod|identity|iban/i;

export function analyzeFormSignals(snapshot, context = {}) {
  const signals = [];
  const identitySensitive = isIdentitySensitive(context.pageType);

  if (!snapshot.forms.length) {
    signals.push(signal({
      id: "forms-none-detected",
      category: "formSignals",
      type: "info",
      severity: "low",
      scoreImpact: 0,
      title: "No forms detected",
      shortExplanation: "No login, checkout or data collection forms were found on this page.",
      evidence: "0 forms",
      confidence: 0.86,
      recommendation: "Risk from forms is low on this page, but links may still lead to forms elsewhere."
    }));
    return signals;
  }

  for (const form of snapshot.forms.slice(0, 8)) {
    const hasPassword = form.fields.some((field) => field.type === "password");
    const fieldText = form.fields.map((field) => `${field.name} ${field.label} ${field.type}`).join(" ");
    const hasPayment = /\b(card[-_ ]?number|cc|credit|cvv|cvc|expiry|iban|numer[-_ ]?karty|karta[-_ ]?(platnicza|kredytowa))\b/i.test(fieldText);
    const hasSensitive = form.fields.some((field) => SENSITIVE_NAMES.test(`${field.name} ${field.label} ${field.type}`));
    const collectsPersonalData = form.fields.some((field) => /(^|\b)(email|phone|tel|imie|nazwisko|address|adres|pesel|document|dowod)(\b|$)/i.test(`${field.name} ${field.label} ${field.type}`)) ||
      form.fields.some((field) => /\b(name)\b/i.test(`${field.name} ${field.label} ${field.type}`) && !/product|item|category|search|filter|sort/i.test(`${field.name} ${field.label} ${field.type}`));
    const isSearchOrFilter = form.fields.every((field) => /search|s|query|q|filter|sort|category|kategoria|rok|year|month/i.test(`${field.name} ${field.label} ${field.type}`)) &&
      /search|szukaj|filter|filtr|sort/i.test(`${form.nearbyText || ""} ${form.selector || ""}`);
    const isCartOrQuantity = /cart|koszyk|basket|quantity|qty|ilosc|ilość|add_product|product_id|do koszyka|dodaj do koszyka/i.test(`${form.action || ""} ${fieldText} ${form.nearbyText || ""}`);
    const hasPrivacyNearby = /privacy|prywatno|rodo|gdpr|polityka/i.test(form.nearbyText);

    if (hasPassword) {
      signals.push(signal({
        id: `forms-login-${form.selector}`,
        category: "formSignals",
        type: form.isHttpsAction ? "info" : "danger",
        severity: form.isHttpsAction ? (identitySensitive ? "medium" : "low") : "critical",
        scoreImpact: form.isHttpsAction ? 0 : -28,
        title: "Login form detected",
        shortExplanation: form.isHttpsAction ? "A login form is present and appears to submit over HTTPS." : "A login form may submit outside HTTPS.",
        evidence: form.action || snapshot.url,
        selector: form.selector,
        confidence: 0.88,
        recommendation: form.isHttpsAction ? "Verify the domain before entering a password." : "Do not enter a password here."
      }));
    }

    if (hasPayment) {
      signals.push(signal({
        id: `forms-payment-${form.selector}`,
        category: "formSignals",
        type: isKnownCheckout(form.action) ? "info" : "danger",
        severity: isKnownCheckout(form.action) ? "medium" : "critical",
        scoreImpact: isKnownCheckout(form.action) ? 0 : -32,
        title: "Payment-like fields detected",
        shortExplanation: "The form appears to ask for card or payment data.",
        evidence: form.fields.map((field) => field.name || field.type).slice(0, 5).join(", "),
        selector: form.selector,
        confidence: 0.82,
        recommendation: "Only enter payment data on trusted checkout providers and verified domains."
      }));
    }

    if (hasSensitive && !hasPayment && !hasPassword) {
      signals.push(signal({
        id: `forms-sensitive-fields-${form.selector}`,
        category: "formSignals",
        type: "warning",
        severity: "high",
        scoreImpact: -16,
        title: "Sensitive data fields detected",
        shortExplanation: "The form appears to request sensitive personal identifiers or account data.",
        evidence: form.fields.map((field) => field.name || field.label || field.type).slice(0, 6).join(", "),
        selector: form.selector,
        confidence: 0.72,
        recommendation: "Question why this data is needed and verify privacy/legal information first."
      }));
    }

    if ((hasSensitive || hasPassword || hasPayment || collectsPersonalData) && !isSearchOrFilter && !isCartOrQuantity && !hasPrivacyNearby) {
      signals.push(signal({
        id: `forms-no-privacy-nearby-${form.selector}`,
        category: "formSignals",
        type: "warning",
        severity: "medium",
        scoreImpact: -8,
        title: "Form lacks nearby privacy explanation",
        shortExplanation: "A data collection form should link to privacy information near the submit action.",
        evidence: form.nearbyText.slice(0, 160),
        selector: form.selector,
        confidence: 0.66,
        recommendation: "Before submitting, find how your data will be used."
      }));
    }
  }

  return signals;
}

function isKnownCheckout(action = "") {
  return /stripe|paypal|payu|przelewy24|tpay|adyen|klarna|paynow|checkout/i.test(action);
}
