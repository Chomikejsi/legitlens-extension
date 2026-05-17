import { runAnalyzers } from "../src/analyzers/index.js";
import { onlySignalGroups, scoreSignals } from "../src/core/scoring.js";
import { createSmartReview } from "../src/core/smartReview.js";
import { shouldAutoOpenRiskAlert } from "../src/core/autoOpenPolicy.js";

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

const cases = [
  {
    name: "Wikipedia o wojsku",
    snapshot: page("https://pl.wikipedia.org/wiki/Wojsko", "Wikipedia Wolna encyklopedia Wojsko artykul spis tresci historia armia panstwo", { forms: [searchForm("https://pl.wikipedia.org/w/index.php")] }),
    min: 85,
    noAutoOpen: true
  },
  {
    name: "Wikipedia o BLIK",
    snapshot: page("https://pl.wikipedia.org/wiki/BLIK", "Wikipedia Wolna encyklopedia BLIK system platnosci mobilnych banki kod BLIK opis technologii artykul", { forms: [searchForm("https://pl.wikipedia.org/w/index.php")] }),
    min: 85,
    noAutoOpen: true
  },
  {
    name: "Wikipedia z banerem darowizny",
    snapshot: page("https://pl.wikipedia.org/wiki/Myd%C5%82a", "Wikipedia Wolna encyklopedia Mydla artykul spis tresci wesprzyj Wikipedie darowizna Wplac 10 zl Google Books Google Scholar bez formularza platniczego", {
      links: [
        link("https://donate.wikimedia.org/wiki/Special:FundraiserRedirector?utm_source=donate", "Wplac 10 zl"),
        link("https://books.google.com", "Google Books")
      ],
      forms: [searchForm("https://pl.wikipedia.org/w/index.php")]
    }),
    min: 85,
    noAutoOpen: true
  },
  {
    name: "Google wyniki wyszukiwania",
    snapshot: page("https://www.google.com/search?q=nawoz", "Google Szukaj nawoz wyniki wyszukiwania Allegro Wikipedia sklep poradnik", {
      links: [
        link("https://pl.wikipedia.org/wiki/Nawozy", "Wikipedia nawozy"),
        link("https://allegro.pl/kategoria/nawozy", "Allegro nawozy")
      ]
    }),
    min: 75,
    noAutoOpen: true
  },
  {
    name: "Niebezpiecznik",
    snapshot: page("https://niebezpiecznik.pl/", "Niebezpiecznik cyberbezpieczenstwo phishing BLIK InPost poradnik artykul news ostrzezenie przed scamem"),
    min: 80,
    noAutoOpen: true
  },
  {
    name: "Zaufana Trzecia Strona",
    snapshot: page("https://zaufanatrzeciastrona.pl/", "Zaufana Trzecia Strona security news phishing banki analiza artykul"),
    min: 80,
    noAutoOpen: true
  },
  {
    name: "ChatGPT rozmowa o scamach",
    snapshot: page("https://chatgpt.com/c/test", "ChatGPT OpenAI rozmowa opisuje scam InPost doplata 1,99 zl kod BLIK SMS CVV jako przyklad edukacyjny bez formularzy"),
    min: 90,
    noAutoOpen: true
  },
  {
    name: "YouTube film o scamach",
    snapshot: page("https://www.youtube.com/watch?v=scam", "YouTube film edukacyjny o oszustwach BLIK OLX InPost paczka doplata phishing opis bez linkow do platnosci"),
    min: 80,
    noAutoOpen: true
  },
  {
    name: "Oficjalny InPost",
    snapshot: page("https://inpost.pl/sledzenie-przesylek", "InPost sledzenie przesylek paczka kurier paczkomat status przesylki pomoc kontakt"),
    min: 90,
    noAutoOpen: true
  },
  {
    name: "Fake InPost doplata i karta",
    snapshot: page("https://inpost-doplata-secure.xyz/", "InPost paczka czeka doplac 1,99 zl podaj numer karty CVV kod SMS", {
      forms: [paymentForm("https://inpost-doplata-secure.xyz/pay")]
    }),
    max: 20,
    autoOpen: true
  },
  {
    name: "Fake OLX BLIK",
    snapshot: page("https://olx-odbior-pieniedzy.top/", "OLX kupujacy potwierdz odbior pieniedzy podaj kod BLIK kod SMS poza platforma", {
      forms: [codeForm("https://olx-odbior-pieniedzy.top/verify")]
    }),
    max: 20,
    autoOpen: true
  },
  {
    name: "Fake bank login",
    snapshot: page("https://mbank-login-secure.shop/", "mBank logowanie konto haslo kod SMS bankowosc", {
      forms: [passwordForm("https://mbank-login-secure.shop/post")]
    }),
    max: 15,
    autoOpen: true
  }
];

const results = cases.map((testCase) => {
  const result = scan(testCase.snapshot);
  const score = result.smartReview.suggestedScore;
  const autoOpen = shouldAutoOpenRiskAlert({
    scoring: { score },
    allSignals: result.allSignals,
    securityContext: result.securityContext,
    hostname: result.snapshot.hostname
  });
  const passMin = testCase.min === undefined || score >= testCase.min;
  const passMax = testCase.max === undefined || score <= testCase.max;
  const passAuto = testCase.autoOpen ? autoOpen : testCase.noAutoOpen ? !autoOpen : true;
  return {
    nazwa: testCase.name,
    wynik: score,
    status: result.smartReview.verdict,
    kontekst: result.smartReview.contextLabel,
    autoOpen,
    ok: passMin && passMax && passAuto
  };
});

console.log(JSON.stringify(results, null, 2));

const failed = results.filter((item) => !item.ok);
if (failed.length) {
  throw new Error(`Regresje krytyczne: ${failed.map((item) => item.nazwa).join(", ")}`);
}

function scan(snapshot) {
  const analyzerResult = runAnalyzers(snapshot);
  const groupedSignals = onlySignalGroups(analyzerResult);
  const scoring = scoreSignals(groupedSignals, analyzerResult.pageType);
  const allSignals = Object.values(groupedSignals).flat();
  const result = { pageType: analyzerResult.pageType, aiContext: analyzerResult.aiContext, securityContext: analyzerResult.securityContext, groupedSignals, scoring, allSignals, snapshot };
  return { ...result, smartReview: createSmartReview(result, "pl") };
}

function page(url, text, overrides = {}) {
  const parsed = new URL(url);
  return {
    ...base,
    url,
    protocol: parsed.protocol,
    hostname: parsed.hostname,
    origin: parsed.origin,
    text,
    ...overrides
  };
}

function link(href, text) {
  return { href, hostname: new URL(href).hostname, external: true, text, selector: "a.test", isVisuallyTiny: false };
}

function searchForm(action) {
  return {
    action,
    isHttpsAction: true,
    method: "get",
    selector: "form.search",
    fields: [{ type: "search", name: "search", label: "Szukaj" }],
    isSensitive: false,
    nearbyText: "Szukaj"
  };
}

function passwordForm(action) {
  return {
    action,
    isHttpsAction: action.startsWith("https://"),
    method: "post",
    selector: "form.login",
    fields: [
      { type: "text", name: "login", label: "login" },
      { type: "password", name: "password", label: "haslo" }
    ],
    isSensitive: true,
    nearbyText: "login haslo kod sms"
  };
}

function paymentForm(action) {
  return {
    action,
    isHttpsAction: action.startsWith("https://"),
    method: "post",
    selector: "form.payment",
    fields: [
      { type: "text", name: "card_number", label: "numer karty" },
      { type: "text", name: "cvv", label: "CVV" },
      { type: "text", name: "sms_code", label: "kod SMS" }
    ],
    isSensitive: true,
    nearbyText: "doplac 1,99 zl numer karty CVV kod SMS"
  };
}

function codeForm(action) {
  return {
    action,
    isHttpsAction: action.startsWith("https://"),
    method: "post",
    selector: "form.code",
    fields: [{ type: "text", name: "blik_code", label: "kod BLIK" }],
    isSensitive: true,
    nearbyText: "podaj kod BLIK kod SMS"
  };
}
