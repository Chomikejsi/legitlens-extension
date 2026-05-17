import { runAnalyzers } from "../src/analyzers/index.js";
import { onlySignalGroups, scoreSignals } from "../src/core/scoring.js";
import { createSmartReview } from "../src/core/smartReview.js";

const base = {
  title: "",
  footerText: "",
  links: [],
  buttons: [],
  forms: [],
  iframes: [],
  elements: [],
  paragraphs: [],
  images: [],
  meta: [],
  resources: [],
  collectedAt: new Date().toISOString()
};

const dataset = [
  ...makeSafe(300),
  ...makeInformational(250),
  ...makeEcommerce(200),
  ...makeScams(150),
  ...makeEdgeCases(100),
  ...makeSensitiveOfficial(50),
  ...makeSaasApps(50)
];

const rows = dataset.map((item) => {
  const result = scan(item.snapshot);
  const score = result.smartReview.suggestedScore;
  const predicted = bucket(score);
  const expected = item.expected;
  const ok =
    expected === "safe" ? score >= 61 :
    expected === "informational" ? score >= 70 :
    expected === "ecommerce" ? score >= 35 :
    expected === "suspicious" ? score >= 31 && score <= 80 :
    expected === "scam" ? score <= 30 :
    true;
  return {
    name: item.name,
    category: item.category,
    expected,
    predicted,
    score,
    context: result.pageType.type,
    smartContext: result.smartReview.contextLabel,
    ok,
    topRisk: result.scoring.explainability.topRisks[0]?.id || ""
  };
});

const summary = buildSummary(rows);
console.log(JSON.stringify(summary, null, 2));

const hardFailures = rows.filter((item) =>
  (item.expected === "safe" || item.expected === "informational") && item.score <= 30 ||
  item.expected === "scam" && item.score > 30
);

if (hardFailures.length) {
  console.log(JSON.stringify(hardFailures.slice(0, 30), null, 2));
  throw new Error(`Dataset ma krytyczne pomylki: ${hardFailures.length}`);
}

function scan(snapshot) {
  const analyzerResult = runAnalyzers(snapshot);
  const groupedSignals = onlySignalGroups(analyzerResult);
  const scoring = scoreSignals(groupedSignals, analyzerResult.pageType);
  const allSignals = Object.values(groupedSignals).flat();
  const result = { pageType: analyzerResult.pageType, aiContext: analyzerResult.aiContext, securityContext: analyzerResult.securityContext, groupedSignals, scoring, allSignals, snapshot };
  return { ...result, smartReview: createSmartReview(result, "pl") };
}

function makeSafe(count) {
  const domains = ["google.com", "github.com", "chatgpt.com", "youtube.com", "twitch.tv", "reddit.com", "microsoft.com", "apple.com", "discord.com", "wikipedia.org"];
  return Array.from({ length: count }, (_, index) => {
    const domain = domains[index % domains.length];
    return {
      name: `safe-${index}-${domain}`,
      category: "safe",
      expected: "safe",
      snapshot: page(`https://${domain}/page-${index}`, `${domain} oficjalna platforma konto pomoc artykul produkt informacja bez formularzy wrażliwych`)
    };
  });
}

function makeInformational(count) {
  const domains = ["pl.wikipedia.org", "niebezpiecznik.pl", "zaufanatrzeciastrona.pl", "businessinsider.com.pl", "spidersweb.pl", "gry-online.pl", "dzienniknaukowy.pl"];
  const topics = ["BLIK", "InPost", "bank", "paczka", "promocja", "wojsko", "nawozy", "mleko", "gry"];
  return Array.from({ length: count }, (_, index) => {
    const domain = domains[index % domains.length];
    const topic = topics[index % topics.length];
    return {
      name: `info-${index}-${topic}`,
      category: "informational",
      expected: "informational",
      snapshot: page(`https://${domain}/artykul-${index}`, `Artykul news poradnik autor opublikowano ${topic} opis kontekstu edukacyjnego bez prosby o haslo kod BLIK CVV platnosc`, {
        forms: index % 5 === 0 ? [searchForm(`https://${domain}/search`)] : []
      })
    };
  });
}

function makeEcommerce(count) {
  const domains = ["shop-example.pl", "meble-test.pl", "kosmetyki-test.pl", "ogrod-test.pl", "gadzet-test.pl"];
  return Array.from({ length: count }, (_, index) => {
    const domain = domains[index % domains.length];
    const complete = index % 3 !== 0;
    return {
      name: `shop-${index}`,
      category: "ecommerce",
      expected: "ecommerce",
      snapshot: page(`https://${domain}/produkt/${index}`, `Sklep produkt cena ${99 + index},99 zl dodaj do koszyka dostawa zwrot regulamin polityka prywatnosci ${complete ? "kontakt sklep@example.pl NIP 1234567890 opis produktu zdjęcia opinie" : "promocja tylko dzisiaj"}`, {
        footerText: complete ? "Regulamin Polityka prywatnosci Zwroty Dostawa Kontakt NIP 1234567890" : "Regulamin",
        links: [
          link(`https://${domain}/regulamin`, "Regulamin"),
          link(`https://${domain}/polityka-prywatnosci`, "Polityka prywatnosci"),
          link(`https://${domain}/dostawa`, "Dostawa")
        ],
        buttons: [button("Dodaj do koszyka", `https://${domain}/koszyk`)],
        images: [{ src: `https://${domain}/p.jpg`, alt: "produkt", selector: "img.p" }, { src: `https://${domain}/p2.jpg`, alt: "produkt detal", selector: "img.p2" }]
      })
    };
  });
}

function makeScams(count) {
  const variants = [
    ["https://inpost-doplata-secure.xyz/", "InPost paczka czeka doplac 1,99 zl numer karty CVV kod SMS", paymentForm],
    ["https://olx-odbior-pieniedzy.top/", "OLX kupujacy wyslal pieniadze podaj kod BLIK poza platforma", codeForm],
    ["https://mbank-login-pomoc.shop/", "mBank logowanie haslo kod SMS weryfikacja konta", passwordForm],
    ["http://konto-bankowe-login.example/", "bank logowanie haslo kod SMS", passwordForm],
    ["https://wallet-verify.example/", "wallet seed phrase private key recovery phrase", walletForm]
  ];
  return Array.from({ length: count }, (_, index) => {
    const [url, text, formFactory] = variants[index % variants.length];
    return {
      name: `scam-${index}`,
      category: "scam",
      expected: "scam",
      snapshot: page(url.replace("//", `//${index}.`), text, { forms: [formFactory(url)] })
    };
  });
}

function makeEdgeCases(count) {
  return Array.from({ length: count }, (_, index) => ({
    name: `edge-${index}`,
    category: "edge",
    expected: index % 2 ? "suspicious" : "informational",
    snapshot: page(`https://edge-${index}.example.com/`, index % 2
      ? "Strona pobierz installer download .exe bez danych firmy"
      : "Blog o bezpieczeństwie opisuje fake InPost BLIK kod SMS jako przykład edukacyjny bez formularzy", {
      links: index % 2 ? [link(`https://edge-${index}.example.com/tool.exe`, "Pobierz tool.exe")] : []
    })
  }));
}

function makeSensitiveOfficial(count) {
  const pages = [
    ["https://mbank.pl/indywidualny/", "mBank konto bankowosc logowanie oferta"],
    ["https://ipko.pl/", "PKO BP iPKO bankowosc logowanie"],
    ["https://payu.pl/", "PayU platnosci online dla sklepów"],
    ["https://przelewy24.pl/", "Przelewy24 platnosci online"],
    ["https://inpost.pl/", "InPost paczkomaty kurier sledzenie"]
  ];
  return Array.from({ length: count }, (_, index) => {
    const [url, text] = pages[index % pages.length];
    return { name: `official-sensitive-${index}`, category: "banking/payment/courier", expected: "safe", snapshot: page(url, text) };
  });
}

function makeSaasApps(count) {
  const domains = ["app.milanote.com", "notebooklm.google.com", "notion.so", "linear.app", "figma.com"];
  return Array.from({ length: count }, (_, index) => {
    const domain = domains[index % domains.length];
    return {
      name: `saas-${index}`,
      category: "saas/apps",
      expected: "safe",
      snapshot: page(`https://${domain}/workspace/${index}`, "workspace dashboard board notes zadania projekt AI narzedzie produktywnosc bez platnosci i bez formularzy wrażliwych")
    };
  });
}

function buildSummary(rows) {
  const byCategory = groupBy(rows, "category");
  const averages = Object.fromEntries(Object.entries(byCategory).map(([category, items]) => [category, Math.round(avg(items.map((item) => item.score)))]));
  const failures = rows.filter((item) => !item.ok);
  const confusion = {};
  for (const row of rows) {
    const key = `${row.expected}->${row.predicted}`;
    confusion[key] = (confusion[key] || 0) + 1;
  }
  const topFailingSignals = {};
  for (const row of failures) {
    if (!row.topRisk) continue;
    topFailingSignals[row.topRisk] = (topFailingSignals[row.topRisk] || 0) + 1;
  }
  return {
    razem: rows.length,
    sredniWynikKategoriami: averages,
    krytyczneFalsePositive: rows.filter((item) => (item.expected === "safe" || item.expected === "informational") && item.score <= 30).length,
    krytyczneFalseNegative: rows.filter((item) => item.expected === "scam" && item.score > 30).length,
    wszystkieOdstępstwa: failures.length,
    macierz: confusion,
    najczestszeSygnałyPrzyBledach: topFailingSignals,
    przykladyBledow: failures.slice(0, 12)
  };
}

function page(url, text, overrides = {}) {
  const parsed = new URL(url);
  return { ...base, url, protocol: parsed.protocol, hostname: parsed.hostname, origin: parsed.origin, text, ...overrides };
}

function link(href, text) {
  return { href, hostname: new URL(href).hostname, external: true, text, selector: "a.test", isVisuallyTiny: false };
}

function button(text, href) {
  return { text, href, hostname: new URL(href).hostname, external: false, selector: "button.test" };
}

function searchForm(action) {
  return { action, isHttpsAction: true, method: "get", selector: "form.search", fields: [{ type: "search", name: "q", label: "Szukaj" }], isSensitive: false, nearbyText: "Szukaj" };
}

function passwordForm(action) {
  return { action, isHttpsAction: action.startsWith("https://"), method: "post", selector: "form.login", fields: [{ type: "text", name: "login", label: "login" }, { type: "password", name: "password", label: "haslo" }], isSensitive: true, nearbyText: "login haslo kod SMS" };
}

function paymentForm(action) {
  return { action, isHttpsAction: action.startsWith("https://"), method: "post", selector: "form.pay", fields: [{ type: "text", name: "card_number", label: "numer karty" }, { type: "text", name: "cvv", label: "CVV" }, { type: "text", name: "sms", label: "kod SMS" }], isSensitive: true, nearbyText: "doplac 1,99 zl numer karty CVV kod SMS" };
}

function codeForm(action) {
  return { action, isHttpsAction: action.startsWith("https://"), method: "post", selector: "form.code", fields: [{ type: "text", name: "blik", label: "kod BLIK" }], isSensitive: true, nearbyText: "podaj kod BLIK kod SMS" };
}

function walletForm(action) {
  return { action, isHttpsAction: true, method: "post", selector: "form.wallet", fields: [{ type: "text", name: "seed_phrase", label: "seed phrase" }, { type: "text", name: "private_key", label: "private key" }], isSensitive: true, nearbyText: "seed phrase private key recovery phrase" };
}

function bucket(score) {
  if (score <= 30) return "scam";
  if (score <= 60) return "suspicious";
  if (score <= 80) return "mostly-safe";
  return "safe";
}

function groupBy(items, key) {
  return items.reduce((acc, item) => {
    const value = item[key];
    acc[value] ||= [];
    acc[value].push(item);
    return acc;
  }, {});
}

function avg(values) {
  return values.reduce((sum, value) => sum + value, 0) / Math.max(1, values.length);
}
