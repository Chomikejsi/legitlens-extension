export function classifyPage(snapshot) {
  const text = String(snapshot.text || "").toLowerCase();
  const hostname = String(snapshot.hostname || "").toLowerCase();
  const path = safePath(snapshot.url);
  const forms = Array.isArray(snapshot.forms) ? snapshot.forms : [];
  const links = Array.isArray(snapshot.links) ? snapshot.links : [];
  const buttons = Array.isArray(snapshot.buttons) ? snapshot.buttons : [];
  const contextText = `${hostname} ${path} ${text}`;
  const actionText = `${links.map((link) => `${link.text} ${link.href}`).join(" ")} ${buttons.map((button) => `${button.text} ${button.href}`).join(" ")}`.toLowerCase();

  const scores = {
    checkout: scoreCheckout(contextText, actionText, forms),
    login: scoreLogin(contextText, forms),
    ecommerce: scoreEcommerce(contextText, actionText, forms),
    app: scoreWebApp(contextText, actionText, forms),
    portfolio: scorePortfolio(contextText, actionText),
    business: scoreBusiness(contextText),
    content: scoreContent(contextText)
  };

  if (scores.checkout >= 6 && isActualCheckoutContext(path, contextText, actionText, forms, scores)) {
    return buildType("checkout", "Checkout/payment page", "Strong payment or checkout flow detected.", scores);
  }
  if (scores.ecommerce >= 7 && scores.ecommerce >= scores.portfolio + 3 && scores.ecommerce >= scores.content + 2) {
    return buildType("ecommerce", "E-commerce/product page", "Multiple shopping signals were detected.", scores);
  }
  if (scores.login >= 5 && scores.checkout < 4 && isActualLoginContext(path, contextText, actionText, forms, scores)) {
    return buildType("login", "Login/account page", "Login form or account access detected.", scores);
  }
  if (scores.app >= 5 && scores.app >= scores.ecommerce && scores.login < 5) {
    return buildType("app", "Web app/workspace", "Interactive web application or workspace signals were detected.", scores);
  }
  if (scores.portfolio >= 4 && scores.portfolio >= scores.ecommerce - 1) {
    return buildType("portfolio", "Personal portfolio", "Portfolio/developer profile signals detected.", scores);
  }
  if (scores.content >= 4) return buildType("content", "Content/blog page", "Article or content-page signals detected.", scores);
  if (scores.business >= 4) return buildType("business", "Business/service website", "Service, contact or offer signals detected.", scores);
  return buildType("generic", "General website", "No strong commercial, login or portfolio context detected.", scores);
}

function scoreCheckout(text, actions, forms) {
  let score = 0;
  if (/\b(checkout|billing|pay now|place order)\b|do zaplaty|do zap\u0142aty|zaplac teraz|zap\u0142a\u0107 teraz|finalizuj zamowienie|finalizuj zam\u00f3wienie|przejdz do platnosci|przejd\u017a do p\u0142atno\u015bci|dane karty|numer karty/.test(text)) score += 3;
  if (/\/(?:checkout|payment|billing|pay|platnosc|p\u0142atno\u015b\u0107)(?:\/|$|\?)|\b(?:pay now|place order|continue to checkout)\b|zaplac teraz|zap\u0142a\u0107 teraz|finalizuj zamowienie|finalizuj zam\u00f3wienie|przejdz do platnosci|przejd\u017a do p\u0142atno\u015bci/.test(actions)) score += 3;
  if (/\b(?:koszyk|cart|zamowienie|order)\b/.test(text)) score += 1;
  if (/\b(?:koszyk|cart)\b/.test(actions)) score += 1;
  if (forms.some((form) => form.isSensitive && /card[-_ ]?number|cvv|cvc|payment|platnosc|p\u0142atno\u015b\u0107|checkout|blik/i.test(`${fieldSource(form)} ${form.action}`))) score += 5;
  if (/card number|cvv|cvc|blik|przelewy24|payu|stripe|paypal/.test(text)) score += 3;
  return score;
}

function isActualCheckoutContext(path, text, actions, forms, scores) {
  const onCheckoutPath = /\/(?:checkout|cart|koszyk|zamowienie|order|payment|platnosc|p\u0142atno\u015b\u0107)(?:\/|$)/i.test(path);
  const hasPaymentForm = forms.some((form) =>
    form.isSensitive &&
    /card[-_ ]?number|cvv|cvc|expiry|iban|payment|platnosc|p\u0142atno\u015b\u0107|checkout|blik|kod[-_ ]?(sms|blik)/i.test(`${fieldSource(form)} ${form.action} ${form.nearbyText || ""}`)
  );
  const checkoutAction = /\/(?:checkout|payment|billing|pay|platnosc|p\u0142atno\u015b\u0107)(?:\/|$|\?)|\b(?:pay now|place order|continue to checkout)\b|zaplac teraz|zap\u0142a\u0107 teraz|finalizuj zamowienie|finalizuj zam\u00f3wienie|przejdz do platnosci|przejd\u017a do p\u0142atno\u015bci/i.test(actions);
  const productDetail = /\/products?\//i.test(path) || /dodaj do koszyka|add to cart|wariant|variant|sku|opis produktu/i.test(text);
  const shopHomeOrCategory = /kategorie|bestsellery|okazje|nowosci|nowo\u015bci|wyprzedaz|wyprzeda\u017c|kod rabatowy|sklep internetowy/.test(text) && /koszyk|dostawa|wysylka|wysy\u0142ka|cena|ceny|produkt|meble|krzeslo|krzes\u0142o|stol|st\u00f3\u0142|sofa/.test(text);

  if (hasPaymentForm || onCheckoutPath) return true;
  if (shopHomeOrCategory) return false;
  if (productDetail && scores.ecommerce >= scores.checkout + 3) return false;
  return checkoutAction && scores.checkout >= scores.ecommerce;
}

function scoreLogin(text, forms) {
  let score = 0;
  if (forms.some((form) => (form.fields || []).some((field) => field.type === "password"))) score += 5;
  if (/\b(logowanie|login|sign in|zaloguj|account|konto)\b/.test(text)) score += 2;
  return score;
}

function isActualLoginContext(path, text, actions, forms, scores) {
  const loginPath = /\/(?:login|logowanie|signin|sign-in|konto|account|customer|klient)(?:\/|$|\?)/i.test(path);
  const loginAction = /\/(?:login|logowanie|signin|sign-in|account|customer|klient|auth)(?:\/|$|\?)|zaloguj|logowanie|przypomnij haslo|reset hasla/i.test(actions);
  const hasPassword = forms.some((form) => (form.fields || []).some((field) => field.type === "password"));
  const productOrCategory = scores.ecommerce >= 7 || /dodaj do koszyka|do koszyka|produkt|wariant|cena|dostawa|zwrot|raty|opinie|sklep|koszyk/.test(text);

  if (loginPath || loginAction) return true;
  if (productOrCategory && scores.ecommerce >= scores.login) return false;
  return hasPassword && scores.ecommerce < 7;
}

function scoreEcommerce(text, actions, forms) {
  let score = 0;
  if (/dodaj do koszyka|do koszyka|add to cart|kup teraz|buy now|zamow teraz/.test(actions)) score += 5;
  if (/\b(koszyk|cart)\b/.test(actions)) score += 2;
  if (/\/products?\//.test(text)) score += 3;
  if (/(?:\d{1,5}[,.]\d{2}|\d{2,5})\s?(z\u0142|zl|pln|eur|usd|gbp|\$)/i.test(text)) score += 3;
  if (/\b(cena|ceny|price|wariant|variant|sku|dostawa|wysylka|wysy\u0142ka|shipping|return policy|zwrot|checkout|cart|koszyk|szt|sklep|sklep internetowy|meble|krzeslo|krzes\u0142o|stol|st\u00f3\u0142|fotel|sofa)\b/.test(text)) score += 2;
  if (/kategorie|bestsellery|okazje|nowosci|nowo\u015bci|wyprzedaz|wyprzeda\u017c|kod rabatowy|spring sale|promocje/.test(text) && /koszyk|dostawa|wysylka|wysy\u0142ka|cena|ceny|produkt|meble|krzeslo|krzes\u0142o|stol|st\u00f3\u0142|sofa|szafa|komoda/.test(text)) score += 4;
  if (forms.some((form) => /checkout|cart|koszyk|payment|platnosc|p\u0142atno\u015b\u0107|basket|add_product/i.test(`${form.action} ${fieldSource(form)} ${form.nearbyText || ""}`))) score += 3;
  if (/product designer|product design|digital product|product manager|case study/.test(text)) score -= 4;
  return Math.max(0, score);
}

function scoreWebApp(text, actions, forms) {
  let score = 0;
  if (/\b(app\.|dashboard|workspace|board|canvas|notes|mind map|mindmap|whiteboard|tablica|mapa mysli|notatki|zadania|project board|kanban)\b/.test(text)) score += 4;
  if (/\b(cards|node|nodes|task|tasks|drag|drop|zoom|home|workspace|share|invite)\b/.test(text)) score += 2;
  if (forms.length === 0 && /\b(home|workspace|dashboard|board)\b/.test(text)) score += 1;
  if (/dodaj do koszyka|add to cart|kup teraz|buy now|checkout|koszyk|produkt|product/.test(`${text} ${actions}`)) score -= 4;
  return Math.max(0, score);
}

function scorePortfolio(text, actions) {
  let score = 0;
  if (/portfolio|projekty|projects|case study|selected work|my work|work experience/.test(text)) score += 3;
  if (/github\.io|github|linkedin|behance|dribbble|resume|cv/.test(text)) score += 3;
  if (/frontend|developer|programista|react|javascript|typescript|node|automation|ai|designer|ux|ui/.test(text)) score += 2;
  if (/repozytor|repository|live demo|source code|zobacz projekt|view project/.test(`${text} ${actions}`)) score += 2;
  if (/dodaj do koszyka|add to cart|kup teraz|buy now|checkout|koszyk/.test(`${text} ${actions}`)) score -= 5;
  return Math.max(0, score);
}

function scoreBusiness(text) {
  let score = 0;
  if (/uslugi|services|oferta|offer|konsultac|wycena|umow|kontakt|contact|agency|studio/.test(text)) score += 4;
  if (/case study|realizacje|clients|klienci|trusted by/.test(text)) score += 2;
  return score;
}

function scoreContent(text) {
  let score = 0;
  if (/blog|article|artykul|artykuly|news|newsroom|aktualnosc|aktualnosci|wiadomosci|archiwum wiadomosci|poradnik|czytaj|opublikowano|autor|recenzje|opinie|forum|wiki|wikipedia|encyklopedia|leksykon|haslo encyklopedyczne|asortyment/.test(text)) score += 4;
  if (/spis tresci|edytuj kod zrodlowy|wolna encyklopedia|produkt spozywczy|sklad chemiczny|rola i znaczenie/.test(text)) score += 2;
  return score;
}

function buildType(type, label, reason, scores) {
  return { type, label, reason, scores };
}

function safePath(value) {
  try {
    return new URL(value).pathname.toLowerCase();
  } catch {
    return "";
  }
}

function fieldSource(form) {
  return (form.fields || []).map((field) => `${field.type || ""} ${field.name || ""} ${field.label || ""}`).join(" ");
}

export function isCommerceLike(pageType) {
  return pageType?.type === "ecommerce" || pageType?.type === "checkout";
}

export function isIdentitySensitive(pageType) {
  return pageType?.type === "login" || pageType?.type === "checkout";
}
