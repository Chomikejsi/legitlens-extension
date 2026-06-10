import { signal, countMatches, hasAny } from "../core/signal.js";
import { isCommerceLike } from "../core/classifier.js";

export function analyzeEcommerceSignals(snapshot, context = {}) {
  const signals = [];
  const commerceLike = isCommerceLike(context.pageType);
  const text = snapshot.text || "";
  const priceMatches = [...text.matchAll(/(?:\d{1,4}[,.]\d{2}|\d{2,5})\s?(?:z\u0142|zl|pln|eur|usd|gbp|€|\$)/gi)];
  const discountMatches = [...text.matchAll(/[-–]\s?(?:7\d|8\d|9\d)%|\b(?:70|80|90)%\s?(?:off|taniej|rabatu)/gi)];
  const urgencyMatches = [...fold(text).matchAll(/tylko dzis|ostatnia szansa|zostal(?:o|y|a)?\s+(?:tylko\s+)?\d+\s+(?:szt|sztuk|par|egzemplarzy)|limitowana oferta|limited offer|only today|last chance|konczy sie|pospiesz/gi)];
  const countdowns = snapshot.elements.filter((item) => /timer|countdown|odlicz/i.test(`${item.className} ${item.id}`) || /konczy sie za|ends in|time left/i.test(item.text));
  const dealsOrContent = isDealsOrContentPage(snapshot, context.pageType);
  const purchaseActions = `${snapshot.buttons.map((button) => button.text).join(" ")} ${snapshot.links.map((link) => `${link.text} ${link.href}`).join(" ")}`;
  const productSignals = hasAny(`${text} ${purchaseActions}`, ["dodaj do koszyka", "do koszyka", "kup teraz", "checkout", "koszyk", "cart", "wariant"]) ||
    (!dealsOrContent && hasAny(text, ["produkt"]));
  const commercePlatforms = detectCommercePlatforms(snapshot);
  const officialPlatform = context.securityContext?.platformContext?.officialPlatform || "";

  if (commercePlatforms.length && (commerceLike || productSignals)) {
    signals.push(signal({
      id: `ecommerce-platform-${slug(commercePlatforms[0])}`,
      category: "ecommerceSignals",
      type: "info",
      severity: "low",
      scoreImpact: 0,
      title: "Shop platform detected",
      shortExplanation: "The store appears to use a known e-commerce platform. This alone is not a risk.",
      evidence: commercePlatforms.slice(0, 3).join(", "),
      confidence: 0.82,
      recommendation: "Treat the platform as technical context, not proof of safety or fraud."
    }));
  }

  if (priceMatches.length && (commerceLike || productSignals)) {
    signals.push(signal({
      id: "ecommerce-prices-detected",
      category: "ecommerceSignals",
      type: "positive",
      severity: "medium",
      scoreImpact: 5,
      title: "Prices detected",
      shortExplanation: "Visible prices make the offer easier to verify.",
      evidence: priceMatches.slice(0, 4).map((match) => match[0]).join(", "),
      confidence: 0.84,
      recommendation: "Compare total price, delivery and return conditions before buying."
    }));
  } else if (productSignals || commerceLike) {
    signals.push(signal({
      id: "ecommerce-price-missing",
      category: "ecommerceSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -7,
      title: "Product flow detected but price is unclear",
      shortExplanation: "A shop-like page should make price easy to verify.",
      evidence: "No obvious price found",
      confidence: 0.68,
      recommendation: "Do not proceed until the final price and delivery costs are clear."
    }));
  }

  if (discountMatches.length && (commerceLike || productSignals)) {
    signals.push(signal({
      id: "ecommerce-extreme-discounts",
      category: "ecommerceSignals",
      type: "danger",
      severity: "high",
      scoreImpact: -16,
      title: "Extreme discount language detected",
      shortExplanation: "Very large discounts can be legitimate, but they are common in deceptive shops.",
      evidence: discountMatches.slice(0, 3).map((match) => match[0]).join(", "),
      confidence: 0.78,
      recommendation: "Verify price history, seller identity and return policy before buying."
    }));
  } else if (discountMatches.length && dealsOrContent) {
    signals.push(signal({
      id: "content-deal-discounts",
      category: "ecommerceSignals",
      type: "info",
      severity: "low",
      scoreImpact: 0,
      title: "Deal or discount wording detected",
      shortExplanation: "Discount wording fits this content/deals context and is not treated as a shopping risk by itself.",
      evidence: discountMatches.slice(0, 3).map((match) => match[0]).join(", "),
      confidence: 0.72,
      recommendation: "If you leave this portal to buy something, verify the destination store separately."
    }));
  }

  if ((urgencyMatches.length || countdowns.length) && (commerceLike || productSignals)) {
    signals.push(signal({
      id: "ecommerce-urgency-pressure",
      category: "ecommerceSignals",
      type: "warning",
      severity: urgencyMatches.length + countdowns.length > 2 ? "high" : "medium",
      scoreImpact: urgencyMatches.length + countdowns.length > 2 ? -14 : -8,
      title: "Urgency pressure detected",
      shortExplanation: "The page uses urgency or scarcity language.",
      evidence: urgencyMatches.slice(0, 3).map((match) => match[0]).join(", ") || countdowns[0]?.text,
      selector: countdowns[0]?.selector,
      confidence: 0.74,
      recommendation: "Slow down and verify the seller before reacting to time pressure."
    }));
  }

  const aggressiveCta = snapshot.buttons.filter((button) => /kup natychmiast|buy now|zamow teraz|odbierz teraz|claim now|kliknij teraz/i.test(button.text));
  if (aggressiveCta.length && (commerceLike || productSignals)) {
    signals.push(signal({
      id: "ecommerce-aggressive-cta",
      category: "ecommerceSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -6,
      title: "Aggressive CTA detected",
      shortExplanation: "High-pressure calls to action can push users into fast decisions.",
      evidence: aggressiveCta[0].text,
      selector: aggressiveCta[0].selector,
      confidence: 0.7,
      recommendation: "Review the offer calmly and check return/payment terms first."
    }));
  }

  const hasDescription = snapshot.paragraphs.some((item) => item.text.length > 120);
  const hasImages = snapshot.images.length >= 2;
  const hasDelivery = /dostaw|wysyl|kurier|delivery|shipping/i.test(text);
  const hasReviews = /opinie|reviews|recenzje|gwiazdk/i.test(text);

  if ((productSignals || commerceLike) && hasDescription && hasImages && hasDelivery) {
    signals.push(signal({
      id: "ecommerce-product-info-complete",
      category: "ecommerceSignals",
      type: "positive",
      severity: "medium",
      scoreImpact: 7,
      title: "Product page has useful purchase information",
      shortExplanation: "The page includes product detail, images and delivery-related information.",
      evidence: `${snapshot.images.length} images, delivery info detected`,
      confidence: 0.72,
      recommendation: "Still check seller identity and return rules before paying."
    }));
  } else if (productSignals || commerceLike) {
    signals.push(signal({
      id: "ecommerce-product-info-thin",
      category: "ecommerceSignals",
      type: "warning",
      severity: "medium",
      scoreImpact: -8,
      title: "Product information looks incomplete",
      shortExplanation: "A purchase page should include description, photos, delivery and trust details.",
      evidence: `description=${hasDescription}, images=${hasImages}, delivery=${hasDelivery}, reviews=${hasReviews}`,
      confidence: 0.68,
      recommendation: "Avoid buying until you can verify product details, delivery and seller policies."
    }));
  }

  const directTransfer = /przelew\s+tradycyjny|przelew\s+bezposredni|bank transfer only|western union|crypto only|blik na telefon/i.test(text);
  if (directTransfer && (commerceLike || productSignals)) {
    signals.push(signal({
      id: "ecommerce-direct-transfer",
      category: "ecommerceSignals",
      type: "danger",
      severity: "high",
      scoreImpact: -18,
      title: "Risky payment wording detected",
      shortExplanation: "Direct transfer or unusual payment-only methods reduce buyer protection.",
      evidence: "Direct/unusual payment wording",
      confidence: 0.76,
      recommendation: "Prefer trusted payment processors with buyer protection."
    }));
  }

  const dropshipping = collectDropshippingHints({
    snapshot,
    text,
    platforms: commercePlatforms,
    discountMatches,
    urgencyMatches,
    countdowns,
    hasDelivery,
    productSignals,
    commerceLike,
    officialPlatform
  });
  if ((productSignals || commerceLike) && !officialPlatform && !isLargeMarketplace(officialPlatform) && dropshipping.score >= 5) {
    const strong = dropshipping.score >= 7;
    signals.push(signal({
      id: "ecommerce-possible-dropshipping",
      category: "ecommerceSignals",
      type: "danger",
      severity: strong ? "high" : "medium",
      scoreImpact: strong ? -14 : -8,
      title: "Possible dropshipping-style offer",
      shortExplanation: "The product page combines several patterns often seen in dropshipping-style stores, but this is not proof by itself.",
      evidence: dropshipping.reasons.slice(0, 5).join("; "),
      confidence: strong ? 0.76 : 0.64,
      recommendation: "Compare the product name, image and final price on large marketplaces such as AliExpress or Temu before buying.",
      whyItMatters: "Some stores resell generic imported products with higher margins, longer delivery or weaker return support."
    }));
  }

  const exclamationCount = countMatches(text, /!/g);
  if (exclamationCount > 20 && productSignals) {
    signals.push(signal({
      id: "ecommerce-hype-heavy",
      category: "ecommerceSignals",
      type: "warning",
      severity: "low",
      scoreImpact: -4,
      title: "Product page uses heavy hype",
      shortExplanation: "Lots of exclamation marks can signal pressure-focused selling.",
      evidence: `${exclamationCount} exclamation marks`,
      confidence: 0.6,
      recommendation: "Treat emotional selling as a reason to verify facts more carefully."
    }));
  }

  return signals;
}

function isDealsOrContentPage(snapshot, pageType) {
  if (pageType?.type !== "content") return false;
  const source = `${snapshot.hostname || ""} ${snapshot.url || ""} ${snapshot.text || ""}`.toLowerCase();
  return /lowcygier|lowcy gier|gry za darmo|za darmo|darmowe gry|free games|promocj|okazj|recenzje|aktualnosci|news|portal|blog|forum|wiki|wikipedia|encyklopedia|leksykon|asortyment|produkt spozywczy/.test(source);
}

function detectCommercePlatforms(snapshot) {
  const source = fold([
    snapshot.url,
    snapshot.hostname,
    snapshot.text,
    ...(snapshot.resources || []).map((item) => `${item.url || ""} ${item.type || ""}`),
    ...(snapshot.links || []).map((item) => `${item.text || ""} ${item.href || ""}`),
    ...(snapshot.forms || []).map((item) => `${item.action || ""} ${(item.fields || []).map((field) => `${field.name || ""} ${field.label || ""}`).join(" ")}`),
    ...(snapshot.meta || []).map((item) => `${item.name || ""} ${item.property || ""} ${item.content || ""}`)
  ].join(" "));

  const checks = [
    ["Shopify", /cdn\.shopify\.com|myshopify\.com|shopify|\/cart\/add|shopify-section|shopify-payment-button/],
    ["WooCommerce", /woocommerce|wp-content\/plugins\/woocommerce|wc-ajax|add-to-cart|wp-json\/wc|woocommerce-page/],
    ["PrestaShop", /prestashop|\/modules\/ps_|controller=product|id_product|blockcart/],
    ["Shoper", /shoper|shoparena|shop5|shop6|shop7|shop8|shop9/],
    ["IdoSell", /idosell|iai-shop|iai\.pl|basketedit/],
    ["Wix Stores", /wixstatic|wixstores|wix\.com\/stores|wix-ecommerce/],
    ["Magento", /magento|mage\/|static\/version\d+|customer\/section\/load|checkout\/cart/],
    ["OpenCart", /opencart|route=checkout|route=product|index\.php\?route=/],
    ["Shopware", /shopware|storefront|sw-cache-hash|widgets\/checkout/],
    ["SaaS shop engine", /sky-shop|atomstore|redcart|baselinker|clickshop|iai|ecommerce-platform/]
  ];

  return checks
    .filter(([, regex]) => regex.test(source))
    .map(([name]) => name);
}

function collectDropshippingHints({ snapshot, text, platforms, discountMatches, urgencyMatches, countdowns, hasDelivery, productSignals, commerceLike, officialPlatform }) {
  const source = fold([
    snapshot.hostname,
    snapshot.url,
    text,
    ...(snapshot.links || []).map((link) => `${link.text || ""} ${link.href || ""}`),
    ...(snapshot.images || []).map((image) => `${image.alt || ""} ${image.src || ""}`),
    ...(snapshot.meta || []).map((item) => `${item.name || ""} ${item.property || ""} ${item.content || ""}`),
    ...(snapshot.offerProfile?.struckPrices || []),
    ...(snapshot.offerProfile?.packageOptions || []),
    ...(snapshot.offerProfile?.countdownTexts || []),
    ...(snapshot.offerProfile?.healthClaims || []),
    ...(snapshot.offerProfile?.socialProofClaims || [])
  ].join(" "));
  const reasons = [];
  let score = 0;

  if (platforms.some((name) => /shopify|woocommerce|prestashop|shoper|wix|opencart|saas/i.test(name))) {
    score += 1;
    reasons.push(`shop engine: ${platforms.slice(0, 2).join(", ")}`);
  }

  if (officialPlatform && !isLargeMarketplace(officialPlatform)) {
    score = Math.max(0, score - 1);
  }

  if (discountMatches.length) {
    score += 2;
    reasons.push("very large discount or promo wording");
  }

  if (urgencyMatches.length || countdowns.length) {
    score += urgencyMatches.length + countdowns.length > 2 ? 2 : 1;
    reasons.push("urgency or scarcity wording");
  }

  if (/wysylka\s*(?:7|10|14|15|20|21|30|35|45)\s*[-–]\s*(?:14|21|30|45|60)\s*dni|czas\s+dostawy.{0,30}(?:14|21|30|45|60)\s*dni|dostawa.{0,30}(?:14|21|30|45|60)\s*dni|delivery.{0,30}(?:14|21|30|45|60)\s*days|shipping.{0,30}(?:14|21|30|45|60)\s*days|magazyn\s+zagraniczny|wysylka\s+z\s+zagranicy|global\s+warehouse|overseas\s+warehouse|china|chiny|cn\s+warehouse|importowany|importer|supplier|vendor/.test(source)) {
    score += 2;
    reasons.push("long, imported or overseas delivery wording");
  }

  if (/aliexpress|ali\s?express|temu|shein|alibaba|1688\.com|made-in-china/.test(source)) {
    score += 3;
    reasons.push("mentions large Chinese marketplaces or suppliers");
  }

  if (/viral|hit\s+internetu|must\s+have|najlepszy\s+prezent|gadzet|gadget|nowosc\s+\d{4}|as\s+seen\s+on|tiktok\s+made\s+me\s+buy|idealny\s+prezent/.test(source)) {
    score += 1;
    reasons.push("generic viral-product wording");
  }

  const retroConsolePattern = /konsol[ae]\s+retro|retro\s+konsol|plug\s*(?:&|and)?\s*play|game\s*stick|tv\s*stick|emulator|emulacja|pady|padami|joystick/.test(source);
  const hugeGameLibrary = /(?:\d{1,3}(?:[ .]\d{3})+|\d{4,6})\s*(?:gier|games)|(?:\d{1,3})\s*(?:systemow|systems)|ponad\s+\d{1,3}\s*system/.test(source);
  if (retroConsolePattern && hugeGameLibrary) {
    score += 3;
    reasons.push("generic retro-console bundle with huge game-library claims");
  } else if (retroConsolePattern) {
    score += 1;
    reasons.push("generic retro-console or accessory bundle pattern");
  }

  if (/podlaczasz\s+i\s+grasz|plug\s*(?:&|and)?\s*play|2\s*pady|dwa\s*pady|bez\s+instalacji|gotowa\s+do\s+gry/.test(source)) {
    score += 1;
    reasons.push("plug-and-play bundle wording");
  }

  if (/playstation|psp|nintendo|n64|game\s*boy|sega|xbox/.test(source) && retroConsolePattern && !/sony|nintendo\.com|playstation\.com|xbox\.com/.test(source)) {
    score += 1;
    reasons.push("compatibility badges for well-known gaming brands");
  }

  if (hasDelivery && /(darmowa\s+dostawa|free\s+shipping).{0,80}(caly\s+swiat|worldwide|global|zagranicy)/.test(source)) {
    score += 1;
    reasons.push("worldwide/free-shipping import pattern");
  }

  if ((productSignals || commerceLike) && /(brak\s+marki|no\s+brand|generic|uniwersalny|bez\s+logo)/.test(source)) {
    score += 1;
    reasons.push("generic or no-brand product wording");
  }

  if (/(?:1|2|3|4)\s*[x×].{0,45}(?:-\s?\d{1,2}%|darmowa\s+wysylka|free\s+shipping)|kup\s+(?:2|3|4).{0,30}(?:taniej|rabatu|znizki)|quantity\s+discount|rabat\s+ilosciowy/.test(source)) {
    score += 1;
    reasons.push("multi-pack quantity discount pattern");
  }

  if (
    /(?:1|2|3|4)\s*(?:para|pary|par|sztuka|sztuki|sztuk|zestaw|zestawy).{0,80}(?:oszczedzasz|gratis|najpopularniejs|najbardziej\s+oplacal|oferta\s+specjalna)/.test(source) &&
    /(?:2|3|4)\s*(?:para|pary|par|sztuka|sztuki|sztuk|zestaw|zestawy)/.test(source)
  ) {
    score += 1;
    reasons.push("tiered multi-pack pricing with savings prompts");
  }

  if (
    /polecane\s+przez\s+(?:ortoped|lekarz|specjalist)|natychmiastowa\s+ulga|lagodz(?:i|ace)\s+bol|redukcj[ae]\s+nacisku|korekcj[ae]\s+postawy/.test(source) &&
    (discountMatches.length || urgencyMatches.length || countdowns.length)
  ) {
    score += 1;
    reasons.push("strong health or expert claims combined with sales pressure");
  }

  if (/\d{3,}\+?\s+zadowolonych\s+klientow.{0,40}(?:ostatni(?:ch)?\s+)?\d+\s+miesiecy/.test(source)) {
    score += 1;
    reasons.push("large recent-customer claim used as social proof");
  }

  if (/(?:bonus|gratis).{0,35}(?:ebook|e-book|poradnik|kurs|prezent)/.test(source) && (discountMatches.length || urgencyMatches.length)) {
    score += 1;
    reasons.push("digital bonus bundled with a pressured product offer");
  }

  if (/(?:opinie|reviews?)\s*[:(]?\s*(?:[1-9]\d{3,}|[1-9]\d{2}\s?[+])/i.test(source) && /wentylator|solar|usb|gadzet|gadget|masazer|odstraszacz|projektor|mini\s+drukarka|lokalizator|trymer|organizer|lampka/.test(source)) {
    score += 1;
    reasons.push("unusually high review count for a generic novelty product");
  }

  if (/czapk[ai].{0,40}(?:wentylator|solar|slonecz)|wentylator.{0,40}czapk|solar\s+fan\s+cap|usb\s+fan\s+cap/.test(source)) {
    score += 2;
    reasons.push("generic novelty product commonly resold across marketplaces");
  }

  if (/(?:90|100|120)\s+dni.{0,40}(?:zwrot|gwarancj|money\s*back)|platn[aejy].{0,30}(?:gwarancj|ochron[ae]|ubezpieczen)/.test(source)) {
    score += 1;
    reasons.push("extended guarantee or paid protection used as a sales upsell");
  }

  if (/magazyn\s+w\s+ue|eu\s+warehouse|express\s+dostawa|express\s+delivery/.test(source) && (discountMatches.length || urgencyMatches.length || countdowns.length)) {
    score += 1;
    reasons.push("local-warehouse or express-delivery claim combined with sales pressure");
  }

  return { score, reasons };
}

function isLargeMarketplace(platform = "") {
  return /aliexpress|alibaba|amazon|allegro|kaufland|castorama|leroy merlin|obi|lidl|biedronka|carrefour|apple|google|microsoft/i.test(platform);
}

function fold(value = "") {
  return String(value)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

function slug(value = "") {
  return fold(value).replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "unknown";
}
