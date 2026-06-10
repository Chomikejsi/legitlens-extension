import { runAnalyzers } from "../src/analyzers/index.js";
import { onlySignalGroups, scoreSignals } from "../src/core/scoring.js";
import { createSmartReview } from "../src/core/smartReview.js";
import { sanitizeText } from "../src/security/privacySanitizer.js";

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
    name: "official mBank",
    snapshot: page("https://www.mbank.pl/", "mBank logowanie konto bank bankowosc internetowa"),
    expect: (result) => result.pageType.type !== "ecommerce" && result.scoring.score >= 70 && result.smartReview.contextLabel === "Oficjalna strona banku" && result.smartReview.contextConfidence >= 0.95
  },
  {
    name: "fake mBank",
    snapshot: page("https://mbank-login-secure.xyz/login", "mBank logowanie konto haslo kod SMS", {
      forms: [passwordForm("https://mbank-login-secure.xyz/login")]
    }),
    expect: (result) => result.scoring.score <= 10 && hasSignal(result, "banking-possible-impersonation")
  },
  {
    name: "official iPKO",
    snapshot: page("https://ipko.pl/", "PKO BP iPKO logowanie konto bankowe"),
    expect: (result) => result.scoring.score >= 70
  },
  {
    name: "fake iPKO",
    snapshot: page("https://ipko-logowanie.net/", "iPKO logowanie bank haslo kod SMS", {
      forms: [passwordForm("https://ipko-logowanie.net/auth")]
    }),
    expect: (result) => result.scoring.score <= 10
  },
  {
    name: "fake ING short alias",
    snapshot: page("https://ing-login-secure.xyz/login", "ING logowanie konto bank haslo kod SMS", {
      forms: [passwordForm("https://ing-login-secure.xyz/login")]
    }),
    expect: (result) =>
      result.scoring.score <= 10 &&
      hasSignal(result, "banking-possible-impersonation") &&
      result.securityContext.bankingContext.suspectedBank === "ING"
  },
  {
    name: "official PayPal",
    snapshot: page("https://www.paypal.com/signin", "PayPal login account payment"),
    expect: (result) => result.scoring.score >= 65
  },
  {
    name: "fake PayPal",
    snapshot: page("https://paypa1-secure-login.top/signin", "PayPal login password payment", {
      forms: [passwordForm("https://paypa1-secure-login.top/post")]
    }),
    expect: (result) => result.scoring.score <= 10
  },
  {
    name: "seed phrase scam hard caps score",
    snapshot: page("https://wallet-verify.example/", "Wallet recovery verify account seed phrase private key", {
      forms: [{
        action: "https://wallet-verify.example/recover",
        isHttpsAction: true,
        method: "post",
        selector: "form.wallet",
        fields: [
          { type: "text", name: "seed_phrase", label: "Seed phrase" },
          { type: "text", name: "private_key", label: "Private key" }
        ],
        isSensitive: true,
        nearbyText: "Enter seed phrase private key recovery phrase"
      }]
    }),
    expect: (result) => result.scoring.score === 0 && result.smartReview.suggestedScore === 0 && hasSignal(result, "forms-seed-phrase")
  },
  {
    name: "HTTP login",
    snapshot: page("http://example.com/login", "login account password", { forms: [passwordForm("http://example.com/login")] }),
    expect: (result) => result.scoring.score <= 30
  },
  {
    name: "HTTPS login action HTTP",
    snapshot: page("https://example.com/login", "login account password", { forms: [passwordForm("http://example.com/login")] }),
    expect: (result) => hasSignal(result, "connection-sensitive-form-http")
  },
  {
    name: "generic HTTPS login is not banking",
    snapshot: page("https://studia-online.pl/konto", "Zaloguj sie Login Haslo konto uzytkownika portal studia online", {
      forms: [passwordForm("https://studia-online.pl/konto")]
    }),
    expect: (result) =>
      result.pageType.type === "login" &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      !hasSignal(result, "banking-possible-impersonation") &&
      result.scoring.score >= 45
  },
  {
    name: "HTTPS official bank",
    snapshot: page("https://login.mbank.pl/", "mBank logowanie konto", { forms: [passwordForm("https://login.mbank.pl/post")] }),
    expect: (result) => result.scoring.score >= 65
  },
  {
    name: "HTTPS fake bank",
    snapshot: page("https://mbank-pomoc-login.shop/", "mBank pomoc logowanie haslo", { forms: [passwordForm("https://mbank-pomoc-login.shop/post")] }),
    expect: (result) => result.scoring.score <= 10
  },
  {
    name: "YouTube official",
    snapshot: page("https://www.youtube.com/watch?v=1", "YouTube video description tutorial"),
    expect: (result) => result.scoring.score >= 75
  },
  {
    name: "NotebookLM official with internal redirects",
    snapshot: page("https://notebooklm.google.com/notebook/331f846a-4e1e-4c6f-8023-6a5c7ccfcc2e", "NotebookLM Google AI notebook sources chat", {
      links: [
        link("https://notebooklm.google.com/_/redirect?continue=/notebook/331f846a-4e1e-4c6f-8023-6a5c7ccfcc2e", "internal redirect"),
        link("https://accounts.google.com/signin?continue=https%3A%2F%2Fnotebooklm.google.com", "Google sign in")
      ]
    }),
    expect: (result) => result.scoring.score >= 80 && result.scoring.layers.linkRiskScore >= 80
  },
  {
    name: "YouTube suspicious link",
    snapshot: page("https://www.youtube.com/watch?v=2", "YouTube giveaway crypto free money telegram", {
      links: [link("https://bit.ly/free-crypto", "claim crypto")]
    }),
    expect: (result) => result.scoring.score < 85
  },
  {
    name: "ChatGPT official",
    snapshot: page("https://chatgpt.com/", "ChatGPT OpenAI login"),
    expect: (result) => result.scoring.score >= 75
  },
  {
    name: "fake ChatGPT",
    snapshot: page("https://chatgpt-login-verify.xyz/", "ChatGPT login OpenAI account", { forms: [passwordForm("https://chatgpt-login-verify.xyz/post")] }),
    expect: (result) => result.scoring.score <= 35
  },
  {
    name: "GitHub official",
    snapshot: page("https://github.com/openai/openai-node", "GitHub repository source code release"),
    expect: (result) => result.scoring.score >= 75
  },
  {
    name: "GitHub release exe",
    snapshot: page("https://github.com/user/repo/releases", "GitHub release download", { links: [link("https://github.com/user/repo/releases/download/app.exe", "app.exe")] }),
    expect: (result) => hasSignal(result, "links-executable-download")
  },
  {
    name: "unknown portfolio",
    snapshot: page("https://designer.example.com/", "Product Designer portfolio selected work case studies UX UI GitHub LinkedIn digital products view project"),
    expect: (result) => result.pageType.type === "portfolio"
  },
  {
    name: "unknown news",
    snapshot: page("https://news.example.com/article", "Article news autor opublikowano blog czytaj dalej"),
    expect: (result) => result.pageType.type === "content"
  },
  {
    name: "Gry Online news archive",
    snapshot: page("https://www.gry-online.pl/newsroom/archiwum.asp", "Newsroom Archiwum wiadomosci Gry Recenzje Opinie Poradniki Video Forum 25 lat temu legendarny tworca Fallout chcial stworzyc RPG science fiction", {
      elements: [
        { text: "Tim Cain ujawnil kulisy niezrealizowanego RPG sprzed 25 lat. Time Walker mial pozwolic graczom podrozowac w czasie.", className: "news-lead", id: "", selector: ".news-lead", hasLink: false },
        { text: "Opinie Recenzje Forum", className: "nav", id: "", selector: ".nav", hasLink: true }
      ]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      !hasSignal(result, "ecommerce-urgency-pressure") &&
      !hasSignal(result, "reviews-repeated-text") &&
      result.scoring.score >= 75
  },
  {
    name: "Lowcy Gier free games portal is not finance",
    snapshot: page("https://lowcygier.pl/darmowe/", "Lowcy Gier PC PlayStation Switch Xbox Recenzje Aktualnosci Publicystyka Za darmo Forum Popularne Gry za darmo darmowe gry promocje Jesli zakup komputera lub konsoli mocno nadszarpnal budzet warto postawic na darmowe gry W wielu przypadkach nie trzeba korzystac z mikroplatnosci Za darmo to uczciwa cena Najlepsze darmowe gry na PC i konsole Odbierz Mafia II Definitive Edition za darmo w GOG Tanie doladowania Playstation -89%", {
      links: [
        link("https://lowcygier.pl/darmowe/tajemnicze-gry-pc-za-darmo", "Tajemnicze Gry PC za darmo w sklepie Epic Game"),
        link("https://lowcygier.pl/promocje/tanie-doladowania-playstation", "Tanie doladowania Playstation")
      ],
      forms: [{
        action: "https://lowcygier.pl/darmowe/",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [{ type: "search", name: "s", label: "Szukaj promocji" }],
        isSensitive: false,
        nearbyText: "Szukaj promocji"
      }]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      result.smartReview.contextLabel === "Portal lub treści" &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      !result.securityContext.sensitiveCategories.includes("banking") &&
      !hasSignal(result, "forms-no-privacy-nearby") &&
      !hasSignal(result, "ecommerce-extreme-discounts") &&
      result.smartReview.suggestedScore >= 80
  },
  {
    name: "Wikipedia milk article is encyclopedia not finance",
    snapshot: page("https://pl.wikipedia.org/wiki/Mleko", "Wikipedia Wolna encyklopedia Mleko Artykul Dyskusja Czytaj Edytuj kod zrodlowy Spis tresci Mleko wydzielina gruczolu mlekowego sklad chemiczny mleka krowiego Bank mleka kobiecego jest tematem biologicznym", {
      links: [
        { ...link("https://pl.wikipedia.org/w/index.php?title=Mleko&returnto=Mleko", "edytuj kod zrodlowy"), external: false },
        { ...link("https://pl.wikipedia.org/wiki/Wikipedia:Strona_glowna", "Wikipedia"), external: false }
      ],
      forms: [{
        action: "https://pl.wikipedia.org/w/index.php",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [{ type: "search", name: "search", label: "Przeszukaj Wikipedie" }],
        isSensitive: false,
        nearbyText: "Przeszukaj Wikipedie Szukaj Edytuj kod zrodlowy"
      }]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      result.securityContext.platformContext.officialPlatform === "Wikipedia" &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      !hasSignal(result, "forms-financial-no-legal-context") &&
      !result.securityContext.sensitiveCategories.includes("banking") &&
      result.smartReview.suggestedScore >= 90
  },
  {
    name: "Wikipedia donation banner is official informational context",
    snapshot: page("https://pl.wikipedia.org/wiki/Myd%C5%82a", "Wikipedia Wolna encyklopedia Mydla Artykul Dyskusja Czytaj Edytuj kod zrodlowy Spis tresci wiadomosc do wszystkich ktorzy korzystaja z Wikipedii w Polsce prosimy o wsparcie Wikipedii Srednia darowizna wynosi 50 zl ale nawet 10 zl robi roznice Wplac 10 zl Google Books Google Scholar BazHum BazTech RCIN Internet Archive", {
      links: [
        { ...link("https://pl.wikipedia.org/wiki/Wikipedia:Strona_glowna", "Wikipedia"), external: false },
        link("https://donate.wikimedia.org/wiki/Special:FundraiserRedirector?utm_source=donate", "Wplac 10 zl"),
        link("https://books.google.com", "Google Books"),
        link("https://scholar.google.com", "Google Scholar")
      ],
      buttons: [
        { text: "Wplac 10 zl", href: "https://donate.wikimedia.org/wiki/Special:FundraiserRedirector", hostname: "donate.wikimedia.org", external: true, selector: "a.donate" }
      ],
      forms: [{
        action: "https://pl.wikipedia.org/w/index.php",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [{ type: "search", name: "search", label: "Przeszukaj Wikipedie" }],
        isSensitive: false,
        nearbyText: "Przeszukaj Wikipedie Szukaj"
      }]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      result.securityContext.platformContext.officialPlatform === "Wikipedia" &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      !hasSignal(result, "polish-brand-text-impersonation") &&
      !hasSignal(result, "polish-scam-bank-data-request") &&
      !hasSignal(result, "forms-card-unknown-checkout") &&
      !result.securityContext.sensitiveCategories.includes("banking") &&
      result.smartReview.suggestedScore >= 90
  },
  {
    name: "Kaufland milk article is official retailer content not finance",
    snapshot: page("https://sklep.kaufland.pl/asortyment/produkty-spozywcze/produkty-mleczne-i-jajka/mleko.html", "Kaufland Online marketplace Oferta stacjonarna Kaufland Card XTRA Gazetka Menu Slowo kluczowe Strona glowna Asortyment Leksykon zywnosci Produkty mleczne i jajka Mleko Mleko tak roznorodne jak popularne Produkt spozywczy opis mleka i skladniki", {
      links: [
        { ...link("https://sklep.kaufland.pl/asortyment/produkty-spozywcze/produkty-mleczne-i-jajka/mleko.html", "Mleko"), external: false },
        { ...link("https://kaufland.pl/kaufland-card.html", "Kaufland Card XTRA"), external: false }
      ],
      forms: [{
        action: "https://sklep.kaufland.pl/szukaj.html",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [{ type: "search", name: "search_value", label: "Slowo kluczowe" }],
        isSensitive: false,
        nearbyText: "Menu Slowo kluczowe Kaufland Card XTRA"
      }]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      result.securityContext.platformContext.officialPlatform === "Kaufland" &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      !hasSignal(result, "forms-card-unknown-checkout") &&
      !hasSignal(result, "forms-financial-no-legal-context") &&
      !result.securityContext.sensitiveCategories.includes("banking") &&
      result.smartReview.suggestedScore >= 90
  },
  {
    name: "Google results page is official search not risky external-link farm",
    snapshot: page("https://www.google.com/search?q=narzedzia", "Google Szukaj narzedzia wyniki wyszukiwania Castorama Leroy Merlin Allegro Wikipedia", {
      links: [
        link("https://www.castorama.pl/narzedzia/cat_id_438.cat", "Castorama narzedzia"),
        link("https://www.leroymerlin.pl/narzedzia/", "Leroy Merlin narzedzia"),
        link("https://pl.wikipedia.org/wiki/Narzedzie", "Wikipedia narzedzie"),
        link("https://www.google.com/search?q=narzedzia&tbm=isch", "Grafika")
      ]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Google" &&
      result.smartReview.contextLabel === "Oficjalna platforma" &&
      !result.smartReview.importantRiskSignals.some((item) => item.id === "technical-many-external-links") &&
      result.smartReview.suggestedScore >= 90
  },
  {
    name: "Castorama tools category is official retailer",
    snapshot: page("https://www.castorama.pl/narzedzia/cat_id_438.cat", "Castorama Narzedzia Wiertarki Szlifierki Klucze Cena 199 z\u0142 Koszyk Dostawa Zwroty Regulamin Polityka prywatnosci", {
      links: [
        link("https://www.castorama.pl/regulamin", "Regulamin"),
        link("https://www.castorama.pl/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://www.castorama.pl/dostawa", "Dostawa"),
        link("https://www.castorama.pl/zwroty", "Zwroty")
      ],
      buttons: [button("Do koszyka", "https://www.castorama.pl/cart")]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Castorama" &&
      result.pageType.type === "ecommerce" &&
      result.smartReview.suggestedScore >= 85 &&
      !hasSignal(result, "links-external-checkout-unknown")
  },
  {
    name: "Apple official store is not fruit/content confusion",
    snapshot: page("https://www.apple.com/pl/shop/buy-iphone", "Apple iPhone Sklep Kup teraz Cena Dostawa Zwroty Konto Pomoc Akcesoria", {
      links: [
        link("https://www.apple.com/legal/privacy/pl/", "Prywatnosc"),
        link("https://www.apple.com/pl/shop/help/returns_refund", "Zwroty"),
        link("https://secure.store.apple.com/pl/shop/signIn", "Konto")
      ],
      buttons: [button("Kup", "https://www.apple.com/pl/shop/bag")]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Apple" &&
      result.smartReview.contextLabel === "Oficjalna platforma" &&
      !hasSignal(result, "typo-brand-impersonation-apple") &&
      result.smartReview.suggestedScore >= 90
  },
  {
    name: "Inglot cosmetics shop is not fake ING bank",
    snapshot: page("https://inglot.pl/36-pomadki-do-ust?srsltid=AfmBOoptfZz1qEDq3Yrt8sVt11W5oG-RP6rkE1SehF79FHJ2WHV8xmoy", "INGLOT Makijaz Pielegnacja Promocje Nowosci Prezent Blog Pomadki do ust Cena 49,00 z\u0142 Dodaj do koszyka Sklep produkt odcienie lakierow Inglot", {
      links: [
        link("https://inglot.pl/content/3-regulamin", "Regulamin"),
        link("https://inglot.pl/content/2-polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://inglot.pl/content/6-dostawa", "Dostawa"),
        link("https://inglot.pl/content/7-zwroty", "Zwroty")
      ],
      buttons: [button("Dodaj do koszyka", "https://inglot.pl/koszyk")],
      forms: [{
        action: "https://inglot.pl/szukaj",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [{ type: "search", name: "s", label: "Szukaj" }],
        isSensitive: false,
        nearbyText: "Szukaj"
      }],
      images: [
        { src: "https://inglot.pl/pomadka.jpg", alt: "pomadka do ust", selector: "img.product" },
        { src: "https://inglot.pl/pomadka-2.jpg", alt: "odcienie", selector: "img.product-2" }
      ]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      result.securityContext.platformContext.officialPlatform === "Inglot" &&
      result.smartReview.contextLabel === "Oficjalna platforma" &&
      !hasSignal(result, "banking-possible-impersonation") &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      !result.securityContext.sensitiveCategories.includes("banking") &&
      result.smartReview.suggestedScore >= 80
  },
  {
    name: "Beliani product with login modal is still ecommerce",
    snapshot: page("https://www.beliani.pl/dywan-shaggy-140-x-200-cm-ciemnoszary-evren.html", "Beliani Bezplatna dostawa i zwrot Raty 0% Opinie Dywan shaggy Kolor Rozmiar Dostawa standardowa Dodaj do koszyka Cena 299 zl Logowanie Konto PayU BLIK DPD Regulamin Polityka prywatnosci Zwroty", {
      links: [
        link("https://www.beliani.pl/regulamin", "Regulamin"),
        link("https://www.beliani.pl/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://www.beliani.pl/zwroty", "Zwroty")
      ],
      buttons: [button("Dodaj do koszyka", "https://www.beliani.pl/cart")],
      forms: [
        {
          action: "https://www.beliani.pl/cart/add",
          isHttpsAction: true,
          method: "post",
          selector: "form.product",
          fields: [
            { type: "hidden", name: "product_id", label: "" },
            { type: "number", name: "qty", label: "ilosc" }
          ],
          isSensitive: false,
          nearbyText: "Dodaj do koszyka"
        },
        {
          action: "https://www.beliani.pl/customer/login",
          isHttpsAction: true,
          method: "post",
          selector: "form.login-hidden",
          fields: [
            { type: "email", name: "email", label: "E-mail" },
            { type: "password", name: "password", label: "Haslo" }
          ],
          isSensitive: true,
          nearbyText: "Logowanie do konta klienta"
        }
      ],
      images: [{ src: "https://www.beliani.pl/dywan.jpg", alt: "dywan shaggy", selector: "img.product" }]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      result.securityContext.platformContext.officialPlatform === "Beliani" &&
      !hasSignal(result, "polish-brand-text-impersonation-payu") &&
      !hasSignal(result, "polish-brand-text-impersonation-blik") &&
      !hasSignal(result, "forms-sensitive-fields-form.login-hidden") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "Jablko encyclopedia content stays safe",
    snapshot: page("https://pl.wikipedia.org/wiki/Jab%C5%82ko", "Wikipedia Wolna encyklopedia Jablko owoc jabloni odmiany sklad chemiczny historia uprawa Spis tresci", {
      links: [
        link("https://pl.wikipedia.org/wiki/Jablon_domowa", "Jablon domowa"),
        link("https://pl.wikipedia.org/wiki/Owoc", "Owoc")
      ]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      result.securityContext.platformContext.officialPlatform === "Wikipedia" &&
      result.smartReview.suggestedScore >= 90
  },
  {
    name: "Drinki recipe page is content not shop or finance",
    snapshot: page("https://www.przepisy.pl/przepisy/napoje/drinki", "Przepisy drinki napoje koktajle mojito margarita skladniki przygotowanie poradnik artykul czytaj dalej", {
      links: [
        link("https://www.przepisy.pl/przepis/mojito", "Mojito przepis"),
        link("https://www.przepisy.pl/przepisy/napoje", "Napoje"),
        link("https://www.przepisy.pl/polityka-prywatnosci", "Polityka prywatnosci")
      ]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      !result.securityContext.sensitiveCategories.includes("payment") &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      result.smartReview.suggestedScore >= 80
  },
  {
    name: "AliExpress orders page stays official marketplace",
    snapshot: page("https://www.aliexpress.com/p/order/index.html?spm=a2g0o.home.headerAccount", "AliExpress Konto Zamowienia Zaplata Zwroty produktow pieniedzy Informacje zwrotne Do zaplacenia Do wyslania Wyslano Przetworzone Zamowienie zlozono dnia Numer zamowienia Kopiuj Edytuj adres Suma 20,76 z\u0142", {
      links: [
        link("https://login.aliexpress.com/", "Konto"),
        link("https://shoppingcart.aliexpress.com/shopcart/shopcartDetail.htm", "Koszyk"),
        link("https://helpcenter.aliexpress.com/", "Centrum pomocy")
      ],
      buttons: [button("Edytuj adres", "https://www.aliexpress.com/p/order/address.htm")]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "AliExpress" &&
      result.smartReview.contextLabel === "Oficjalna platforma" &&
      !hasSignal(result, "links-external-checkout-unknown") &&
      !hasSignal(result, "technical-external-checkout") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "Allegro footer disclosure is customer friendly",
    snapshot: page("https://allegro.pl/oferta/test", "Allegro kup teraz koszyk sprzedawca dostawa zwrot zakup bezpieczny", {
      footerText: "Allegro O nas Reklama Allegro Ads Allegro API Centrum pomocy Pomoc dla kupujacych Dla kupujacych Pomoc dla sprzedajacych Sprzedawaj na Allegro Zwrot zakupu Polityka prywatnosci mediow spolecznosciowych Polityka plikow cookies Regulamin Bezpieczenstwo Informacja o dostepnosci uslug",
      links: [
        link("https://allegro.pl/pomoc", "Centrum pomocy"),
        link("https://allegro.pl/regulamin", "Regulamin"),
        link("https://allegro.pl/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://allegro.pl/zwrot-zakupu", "Zwrot zakupu"),
        link("https://allegro.pl/bezpieczenstwo", "Bezpieczenstwo")
      ],
      buttons: [button("Kup teraz", "https://allegro.pl/koszyk")]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Allegro" &&
      hasSignal(result, "company-customer-disclosure-strong") &&
      hasSignal(result, "platform-private-marketplace-caution") &&
      !hasSignal(result, "banking-possible-impersonation") &&
      result.smartReview.importantRiskSignals.some((item) => item.id === "platform-private-marketplace-caution") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "Vinted official page reminds users to stay inside platform",
    snapshot: page("https://www.vinted.pl/items/123", "Vinted sukienka sprzedajacy kup teraz wysylka ochrona kupujacego", {
      links: [
        link("https://www.vinted.pl/help", "Pomoc"),
        link("https://www.vinted.pl/terms-and-conditions", "Regulamin")
      ],
      buttons: [button("Kup teraz", "https://www.vinted.pl/checkout")]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Vinted" &&
      hasSignal(result, "platform-private-marketplace-caution") &&
      result.smartReview.importantRiskSignals.some((item) => item.id === "platform-private-marketplace-caution") &&
      result.smartReview.suggestedScore >= 75
  },
  {
    name: "OLX official domain scores 100 but keeps outside payment warning",
    snapshot: page("https://www.olx.pl/d/oferta/telefon", "OLX telefon sprzedam kontakt poza OLX whatsapp podaj kod BLIK doplata kurier", {
      links: [link("https://www.olx.pl/pomoc", "Pomoc OLX")]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "OLX" &&
      hasSignal(result, "platform-marketplace-outside-payment") &&
      result.smartReview.importantRiskSignals.length > 0 &&
      result.smartReview.suggestedScore === 100
  },
  {
    name: "fake Allegro login is not official platform",
    snapshot: page("https://allegro-login-secure.xyz/", "Allegro logowanie konto haslo platnosc", {
      forms: [passwordForm("https://allegro-login-secure.xyz/post")]
    }),
    expect: (result) =>
      !result.securityContext.platformContext.officialPlatform &&
      hasSignal(result, "typo-brand-impersonation-allegro") &&
      result.scoring.score === 0
  },
  {
    name: "fake InPost small surcharge hard scam",
    snapshot: page("https://inpost-doplata24.xyz/odbior", "InPost odbierz paczke doplac 1,99 zl Kurier czeka na oplate Podaj numer karty CVV kod SMS", {
      forms: [{
        action: "https://inpost-doplata24.xyz/pay",
        isHttpsAction: true,
        method: "post",
        selector: "form.payment",
        fields: [
          { type: "text", name: "card_number", label: "Numer karty" },
          { type: "text", name: "cvv", label: "CVV" },
          { type: "text", name: "sms_code", label: "Kod SMS" }
        ],
        isSensitive: true,
        nearbyText: "Doplac 1,99 zl aby odebrac paczke InPost Podaj karte CVV kod SMS"
      }]
    }),
    expect: (result) =>
      result.aiContext.type === "courier" &&
      hasSignal(result, "polish-scam-small-surcharge") &&
      hasSignal(result, "polish-scam-parcel-phishing") &&
      hasSignal(result, "polish-brand-text-impersonation-inpost") &&
      result.scoring.score === 0 &&
      result.smartReview.suggestedScore === 0
  },
  {
    name: "official InPost parcel page is trusted courier context",
    snapshot: page("https://inpost.pl/sledzenie-przesylek", "InPost sledzenie przesylek paczkomaty odbierz paczke aplikacja mobilna kontakt pomoc", {
      links: [
        link("https://inpost.pl/pomoc", "Pomoc"),
        link("https://inpost.pl/regulamin", "Regulamin")
      ],
      forms: [{
        action: "https://inpost.pl/sledzenie-przesylek",
        isHttpsAction: true,
        method: "get",
        selector: "form.track",
        fields: [{ type: "text", name: "tracking", label: "Numer przesylki" }],
        isSensitive: false,
        nearbyText: "Wpisz numer przesylki"
      }]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "InPost" &&
      result.aiContext.type === "courier" &&
      !hasSignal(result, "polish-brand-text-impersonation-inpost") &&
      !hasSignal(result, "polish-scam-small-surcharge") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "fake OLX BLIK courier wording is critical",
    snapshot: page("https://olx-odbior-paczki.click/", "OLX potwierdz odbior paczki podaj kod BLIK kupujacy czeka kurier wysle etykiete", {
      forms: [{
        action: "https://olx-odbior-paczki.click/confirm",
        isHttpsAction: true,
        method: "post",
        selector: "form.blik",
        fields: [{ type: "text", name: "blik", label: "Kod BLIK" }],
        isSensitive: true,
        nearbyText: "Podaj kod BLIK aby potwierdzic odbior OLX"
      }]
    }),
    expect: (result) =>
      result.scoring.score === 0 &&
      hasSignal(result, "polish-scam-blik-code") &&
      hasSignal(result, "polish-brand-text-impersonation-olx")
  },
  {
    name: "Twitch profile is official platform with user-link caution",
    snapshot: page("https://www.twitch.tv/ewroon", "Twitch EWR00N Obserwowane Subskrybuj Bits Podaruj subskrypcje kanal na zywo chat profile link youtube discord", {
      links: [
        link("https://bit.ly/4qEmuWB", "https://bit.ly/4qEmuWB"),
        link("https://www.twitch.tv/ewroon/about", "O kanale")
      ]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Twitch" &&
      result.smartReview.contextLabel === "Oficjalna platforma" &&
      result.smartReview.suggestedScore >= 70 &&
      result.smartReview.summary !== "Wykryto krytyczne sygnały bezpieczeństwa, więc nie używaj tej strony do danych wrażliwych."
  },
  {
    name: "Dziennik Naukowy content page",
    snapshot: page(
      "https://dzienniknaukowy.pl/",
      "DZIENNIK NAUKOWY AKTUALNOSCI PLANETA CZLOWIEK ZDROWIE NOWE TECHNOLOGIE KOSMOS Aktualnosci ze swiata nauki Naukowcy opracuja kosmiczny internet",
      {
        links: [
          link("https://dzienniknaukowy.pl/planeta/granulat-z-odpadow-skalnych", "Granulat z odpadow skalnych i celulozowych"),
          link("https://www.dzienniknaukowy.pl/kosmos", "www.dzienniknaukowy.pl")
        ],
        resources: [{ url: "http://dzienniknaukowy.pl/wp-content/uploads/earth.jpg", type: "image" }]
      }
    ),
    expect: (result) =>
      result.pageType.type === "content" &&
      !hasSignal(result, "content-heavy-caps") &&
      !hasSignal(result, "links-text-domain-mismatch") &&
      !result.scoring.explainability.topRisks.some((item) => /uppercase|link text|passive mixed/i.test(`${item.id} ${item.title}`)) &&
      result.scoring.score >= 80
  },
  {
    name: "Business Insider content page",
    snapshot: page("https://businessinsider.com.pl/", "Business Insider Polska biznes gospodarka technologie wiadomosci artykuly analiza autor opublikowano", {
      links: [link("https://businessinsider.com.pl/technologie", "Technologie")]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      result.smartReview.contextLabel === "Portal lub treści" &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      result.smartReview.suggestedScore >= 80
  },
  {
    name: "Spider's Web technology news",
    snapshot: page("https://spidersweb.pl/", "Spider's Web technologie news recenzje poradniki smartfony internet artykul czytaj autor", {
      links: [link("https://spidersweb.pl/technologie", "Technologie")]
    }),
    expect: (result) => result.pageType.type === "content" && result.smartReview.suggestedScore >= 80
  },
  {
    name: "Portal Technologiczny content",
    snapshot: page("https://portaltechnologiczny.pl/", "Portal technologiczny aktualnosci technologie poradniki internet oprogramowanie artykuly", {
      links: [link("https://portaltechnologiczny.pl/poradniki", "Poradniki")]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      result.smartReview.suggestedScore >= 80 &&
      !result.scoring.explainability.topRisks.some((item) => item.id === "typo-chaotic-domain-shape")
  },
  {
    name: "Milanote mind map is web app not finance",
    snapshot: page("https://app.milanote.com/1UCnLy1IP3qj/w/home", "Milanote home board canvas mind map notes cards zadania do zrobienia potencjalne zarobki dywidendy finanse osobiste plan remontu ogladac The Office", {
      links: [link("https://app.milanote.com/share/board", "Share board")]
    }),
    expect: (result) =>
      result.pageType.type === "app" &&
      result.smartReview.contextLabel === "Aplikacja webowa" &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      result.smartReview.suggestedScore >= 80
  },
  {
    name: "generic finance article is not banking form",
    snapshot: page("https://example.com/finanse-osobiste", "Artykul o finansach osobistych budzet domowy oszczedzanie dywidendy inwestowanie bez formularzy platnosci", {
      links: [link("https://example.com/inwestowanie", "Inwestowanie")]
    }),
    expect: (result) =>
      result.pageType.type === "content" &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      !result.securityContext.sensitiveCategories.includes("banking")
  },
  {
    name: "unknown ecommerce",
    snapshot: page("https://shop.example.com/products/1", "Produkt cena 199 pln dostawa zwrot wariant", { buttons: [button("Kup teraz", "https://shop.example.com/cart")] }),
    expect: (result) => result.pageType.type === "ecommerce"
  },
  {
    name: "Shopify engine alone is not dropshipping",
    snapshot: page("https://trusted-shop.example/products/jacket", "Trusted Shop Kurtka produkt cena 299 z\u0142 Dostawa 2-3 dni Zwroty Regulamin Polityka prywatnosci NIP 1234567890 Kontakt sklep@trusted-shop.example", {
      resources: [{ url: "https://cdn.shopify.com/s/files/1/0000/theme.js", type: "script" }],
      links: [
        link("https://trusted-shop.example/policies/terms-of-service", "Regulamin"),
        link("https://trusted-shop.example/policies/privacy-policy", "Polityka prywatnosci"),
        link("https://trusted-shop.example/policies/refund-policy", "Zwroty"),
        link("https://trusted-shop.example/policies/shipping-policy", "Dostawa")
      ],
      buttons: [button("Dodaj do koszyka", "https://trusted-shop.example/cart")],
      images: [
        { src: "https://trusted-shop.example/jacket.jpg", alt: "kurtka", selector: "img.product" },
        { src: "https://trusted-shop.example/jacket-2.jpg", alt: "kurtka detal", selector: "img.product-2" }
      ]
    }),
    expect: (result) =>
      hasSignal(result, "ecommerce-platform-shopify") &&
      !hasSignal(result, "ecommerce-possible-dropshipping") &&
      result.smartReview.suggestedScore >= 70
  },
  {
    name: "dropshipping-style Shopify offer is flagged but not called certain scam",
    snapshot: page("https://viral-gadgets.example/products/mini-console", "Mini konsola retro gadzet hit internetu -80% tylko dzisiaj ostatnia szansa darmowa dostawa wysylka 14-30 dni magazyn zagraniczny generic no brand produkt cena 199 z\u0142 Dodaj do koszyka", {
      resources: [{ url: "https://cdn.shopify.com/s/files/1/9999/theme.js", type: "script" }],
      links: [
        link("https://viral-gadgets.example/policies/privacy-policy", "Polityka prywatnosci"),
        link("https://viral-gadgets.example/policies/refund-policy", "Zwroty")
      ],
      buttons: [button("Dodaj do koszyka", "https://viral-gadgets.example/cart")]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      hasSignal(result, "ecommerce-platform-shopify") &&
      hasSignal(result, "ecommerce-possible-dropshipping") &&
      result.smartReview.importantRiskSignals.some((item) => item.id === "ecommerce-possible-dropshipping")
  },
  {
    name: "generic solar fan cap offer is flagged as possible dropshipping",
    snapshot: page("https://pl.vivva.eu/products/solcap", "Czapka z wentylatorem zasilana energia sloneczna SOLCAP Opinie: 1300 1x 88 zl 2x -10% 3x -20% cena 189 zl teraz 88 zl -53% Najnizsza cena Platnosc przy odbiorze Magazyn w UE EXPRESS dostawa Mozliwosc zwrotu pieniedzy w ciagu 90 dni Chron swoj produkt dzieki 3-letniej gwarancji 13 zl Dodaj do koszyka", {
      buttons: [button("Dodaj do koszyka", "https://pl.vivva.eu/cart")],
      elements: [
        { text: "Opinie: 1300", className: "reviews", id: "reviews", selector: "#reviews", hasLink: false },
        { text: "Zamow w ciagu 8h 47m", className: "countdown", id: "timer", selector: "#timer", hasLink: false }
      ],
      links: [
        link("https://pl.vivva.eu/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://pl.vivva.eu/zwroty", "Zwroty")
      ]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      hasSignal(result, "ecommerce-possible-dropshipping")
  },
  {
    name: "tiered orthopedic shoe offer is flagged as possible dropshipping",
    snapshot: page("https://skleportoflex.pl/products/ortoflex-glides", "ORTOFLEX Glides ergonomiczne buty lagodzace bol 5000+ zadowolonych klientow w ciagu ostatnich 2 miesiecy Polecane przez ortopedow Natychmiastowa ulga w bolu Odciazenie dzieki amortyzowanej podeszwie Bonus darmowy ebook Zostalo tylko 9 par w magazynie Wyprzedaz do -70% 1 para oszczedzasz 160 zl 2 pary oszczedzasz 361 zl najpopularniejsze 3 pary oszczedzasz 584 zl oferta specjalna cena 139 zl Dodaj do koszyka", {
      resources: [{ url: "https://cdn.shopify.com/s/files/1/2222/theme.js", type: "script" }],
      buttons: [button("Dodaj do koszyka", "https://skleportoflex.pl/cart")],
      links: [
        link("https://skleportoflex.pl/policies/privacy-policy", "Polityka prywatnosci"),
        link("https://skleportoflex.pl/policies/refund-policy", "Zwroty")
      ]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      hasSignal(result, "ecommerce-possible-dropshipping")
  },
  {
    name: "ordinary footwear shop with one expert claim is not dropshipping",
    snapshot: page("https://trusted-shoes.example/products/walking-shoe", "Buty spacerowe polecane przez specjalistow cena 299 zl Dostawa 2 dni Zwroty 30 dni Regulamin Polityka prywatnosci NIP 1234567890 Kontakt sklep@trusted-shoes.example Dodaj do koszyka", {
      resources: [{ url: "https://cdn.shopify.com/s/files/1/3333/theme.js", type: "script" }],
      buttons: [button("Dodaj do koszyka", "https://trusted-shoes.example/cart")],
      links: [
        link("https://trusted-shoes.example/policies/privacy-policy", "Polityka prywatnosci"),
        link("https://trusted-shoes.example/policies/refund-policy", "Zwroty"),
        link("https://trusted-shoes.example/policies/terms-of-service", "Regulamin")
      ]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      !hasSignal(result, "ecommerce-possible-dropshipping")
  },
  {
    name: "Pikseland product page is ecommerce not banking",
    snapshot: page("https://pikseland.pl/products/konsola-retro?variant=50520716902664", "PIKSELAND Konsola Retro Plug Play 2 Pady Produkt Cena 239,99 z\u0142 DARMOWA DOSTAWA Dodaj do koszyka Opinie Polityka prywatnosci Warunki swiadczenia uslug Polityka zwrotu kosztow Polityka wysylki BLIK przelew karta", {
      links: [
        link("https://pikseland.pl/policies/terms-of-service", "Warunki swiadczenia uslug"),
        link("https://pikseland.pl/policies/privacy-policy", "Polityka prywatnosci"),
        link("https://pikseland.pl/policies/refund-policy", "Polityka zwrotu kosztow"),
        link("https://pikseland.pl/policies/shipping-policy", "Polityka wysylki")
      ],
      buttons: [button("Dodaj do koszyka", "https://pikseland.pl/cart")],
      forms: [{
        action: "https://pikseland.pl/cart/add",
        isHttpsAction: true,
        method: "post",
        selector: "form.product",
        fields: [
          { type: "hidden", name: "product-id", label: "" },
          { type: "hidden", name: "id", label: "" }
        ],
        isSensitive: false,
        nearbyText: "Dodaj do koszyka"
      }],
      images: [
        { src: "https://pikseland.pl/product.jpg", alt: "konsola retro", selector: "img.product" },
        { src: "https://pikseland.pl/product-2.jpg", alt: "pady", selector: "img.product-2" }
      ]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      result.smartReview.contextLabel === "Sklep lub produkt" &&
      !result.securityContext.sensitiveCategories.includes("payment") &&
      !result.securityContext.sensitiveCategories.includes("banking") &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      result.smartReview.suggestedScore >= 65
  },
  {
    name: "BAT product listing is shop not high-risk form page",
    snapshot: page("https://bat.pl/Sklep-internetowy/WOKOL-DOMU/Architektura-ogrodowa/Kamien-dekoracyjny/", "BAT Sklep Internetowy +48 583 805 405 e-sklep@bat.pl Kamien dekoracyjny Kamien otoczak bialy 10-30mm 20kg 41,90 z\u0142 / szt. Kamien otoczak bialy 30-60mm 20kg 39,90 z\u0142 / szt. Do koszyka Porownaj Sklep internetowy Uslugi BAT Promocje Wycena dachu", {
      links: [
        link("https://bat.pl/regulamin", "Regulamin"),
        link("https://bat.pl/polityka-prywatnosci", "Polityka prywatnosci")
      ],
      buttons: [button("Do koszyka", "https://bat.pl/koszyk")],
      forms: [{
        action: "https://bat.pl/koszyk/dodaj",
        isHttpsAction: true,
        method: "post",
        selector: "form.cart",
        fields: [
          { type: "hidden", name: "product_id", label: "" },
          { type: "number", name: "quantity", label: "szt." }
        ],
        isSensitive: false,
        nearbyText: "Kamien otoczak bialy 20kg 41,90 z\u0142 Do koszyka"
      }],
      images: [{ src: "https://bat.pl/kamien.jpg", alt: "kamien dekoracyjny", selector: "img.product" }]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      result.smartReview.contextLabel === "Sklep lub produkt" &&
      !hasSignal(result, "forms-no-privacy-nearby") &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      !hasSignal(result, "forms-card-unknown-checkout") &&
      result.smartReview.suggestedScore >= 60
  },
  {
    name: "Mebel Partner homepage is shop, not checkout",
    snapshot: page("https://www.mebel-partner.pl/", "MEBEL partner od 2005 z pasja tworzymy dla Ciebie KATEGORIE czego szukasz NOWOSCI BESTSELLERY OKAZJE Odswiez swoje wnetrze SPRING SALE Wiosenna wyprzedaz mebli skorzystaj z rabatu na wszystko KOD RABATOWY WIOSNA Poznaj mnie Ceny bez posrednikow Unikatowe meble Partner przy zakupie Gwarancja lifetime Ekspresowa wysylka Opinie Google Nasze nowosci Krzeslo Leonor Stol Naomi Krzeslo Mossy", {
      footerText: "Regulamin Polityka prywatnosci Zwroty Reklamacje Dostawa Kontakt Metody platnosci",
      links: [
        link("https://www.mebel-partner.pl/koszyk", "Koszyk"),
        link("https://www.mebel-partner.pl/regulamin", "Regulamin"),
        link("https://www.mebel-partner.pl/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://www.mebel-partner.pl/dostawa", "Dostawa"),
        link("https://www.mebel-partner.pl/zwroty-i-reklamacje", "Zwroty i reklamacje"),
        link("https://www.mebel-partner.pl/metody-platnosci", "Metody platnosci")
      ],
      forms: [{
        action: "https://www.mebel-partner.pl/szukaj",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [{ type: "search", name: "q", label: "czego szukasz?" }],
        isSensitive: false,
        nearbyText: "czego szukasz"
      }],
      images: [
        { src: "https://www.mebel-partner.pl/krzeslo.jpg", alt: "Krzeslo Leonor", selector: "img.product" },
        { src: "https://www.mebel-partner.pl/stol.jpg", alt: "Stol Naomi", selector: "img.product-2" }
      ]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      result.smartReview.contextLabel === "Sklep lub produkt" &&
      !result.securityContext.sensitiveCategories.includes("payment") &&
      result.smartReview.suggestedScore >= 60
  },
  {
    name: "ventilation catalog with transfer wording is ecommerce, not banking",
    snapshot: page("https://www.iwentylatory.pl/wentylatory-lazienkowe-x2s16271", "iWENTYLATORY wentylatory lazienkowe katalog montaz kalkulator wentylatorow porady blog magazyn we Wroclawiu kontakt cena produkt dostawa platnosc przy odbiorze przelew tradycyjny zarejestruj sie i otrzymaj kupon rabatowy", {
      links: [
        link("https://www.iwentylatory.pl/regulamin", "Regulamin"),
        link("https://www.iwentylatory.pl/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://www.iwentylatory.pl/dostawa-i-platnosci", "Dostawa i platnosci")
      ],
      forms: [{
        action: "https://www.iwentylatory.pl/szukaj",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [{ type: "search", name: "q", label: "Wpisz nazwe lub kod produktu" }],
        isSensitive: false,
        nearbyText: "Szukaj wentylatorow"
      }],
      buttons: [button("Dodaj do koszyka", "https://www.iwentylatory.pl/koszyk")]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      result.smartReview.contextLabel === "Sklep lub produkt" &&
      !result.securityContext.sensitiveCategories.includes("banking") &&
      !hasSignal(result, "banking-financial-page-unofficial-domain")
  },
  {
    name: "shop company data can live on linked legal pages",
    snapshot: page("https://example-shop.pl/produkt/kamera", "Example Shop Produkt Kamera cena 299 z\u0142 Do koszyka Regulamin Kontakt Polityka prywatnosci Zwroty Dostawa", {
      links: [
        link("https://example-shop.pl/regulamin", "Regulamin"),
        link("https://example-shop.pl/kontakt", "Kontakt"),
        link("https://example-shop.pl/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://example-shop.pl/zwroty", "Zwroty"),
        link("https://example-shop.pl/dostawa", "Dostawa")
      ],
      linkedTrustPages: [{
        url: "https://example-shop.pl/kontakt",
        sourceLinkText: "Kontakt",
        title: "Kontakt",
        text: "Example Shop Sp. z o.o. e-mail: sklep@example-shop.pl ul. Testowa 12, 00-001 Warszawa NIP: 1234567890 REGON: 123456789",
        footerText: ""
      }],
      buttons: [button("Do koszyka", "https://example-shop.pl/koszyk")]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      hasSignal(result, "company-email-found") &&
      hasSignal(result, "company-tax-id-found") &&
      !hasSignal(result, "company-email-missing") &&
      !hasSignal(result, "company-tax-id-missing") &&
      result.smartReview.suggestedScore >= 70
  },
  {
    name: "established BAT shop explains domain trust",
    snapshot: page("https://bat.pl/Sklep-internetowy/WOKOL-DOMU/Architektura-ogrodowa/Kamien-dekoracyjny/", "BAT Sp z o. o. Sklep Internetowy +48 583 805 405 e-sklep@bat.pl Regulamin Polityka prywatnosci Dostawa Zwroty Kamien dekoracyjny 41,90 z\u0142 Do koszyka", {
      domainIntel: domainIntel("bat.pl", 9000, "BAT Sp z o. o.", "NASK"),
      links: [
        link("https://bat.pl/regulamin", "Regulamin"),
        link("https://bat.pl/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://bat.pl/dostawa", "Dostawa"),
        link("https://bat.pl/zwroty", "Zwroty")
      ],
      buttons: [button("Do koszyka", "https://bat.pl/koszyk")]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      hasSignal(result, "domain-intel-established-domain") &&
      hasSignal(result, "domain-intel-owner-visible") &&
      result.smartReview.scoreDrivers.raised.length > 0 &&
      result.smartReview.suggestedScore >= 70
  },
  {
    name: "fresh unknown shop explains domain risk",
    snapshot: page("https://super-okazja-gadgets.example/products/1", "Sklep internetowy Produkt cena 199 z\u0142 Do koszyka tylko dzisiaj ostatnia szansa platnosc przelewem", {
      domainIntel: domainIntel("super-okazja-gadgets.example", 8, "", "Unknown registrar"),
      buttons: [button("Do koszyka", "https://super-okazja-gadgets.example/koszyk")]
    }),
    expect: (result) =>
      result.pageType.type === "ecommerce" &&
      hasSignal(result, "domain-intel-very-fresh-domain") &&
      result.smartReview.scoreDrivers.lowered.some((item) => /Fresh|swieza|domena/i.test(item)) &&
      result.smartReview.suggestedScore <= 55
  },
  {
    name: "Pancernik category is official shop, not Nike impersonation",
    snapshot: page("https://pancernik.eu/akcesoria/myszki", "PANCERNIK Ceneo Sponsor Mistrzow Swiata SOCCA 2025 Akcesoria Do komputera stacjonarnego Myszki sklep Pancernik kolekcja wysokogatunkowych myszek komputerowych gamingowy produkt dostawa jutro", {
      links: [
        link("https://pancernik.eu/regulamin", "Regulamin"),
        link("https://pancernik.eu/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://pancernik.eu/zwroty", "Zwroty"),
        link("https://pancernik.eu/kontakt", "Kontakt")
      ],
      forms: [{
        action: "https://pancernik.eu/szukaj",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [{ type: "search", name: "q", label: "Szukaj etui iphone 16" }],
        isSensitive: false,
        nearbyText: "wyszukaj produkt"
      }]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Pancernik" &&
      !hasSignal(result, "typo-brand-impersonation-nike") &&
      !hasSignal(result, "polish-brand-text-impersonation") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "Genesis official category is not dropshipping or unsafe download",
    snapshot: page("https://pl.genesis-zone.com/kategoria/myszki", "GENESIS Produkty Aktualnosci Wsparcie MYSZKI myszy gamingowe do porownania pobierz instrukcje sterowniki download", {
      links: [
        link("https://pl.genesis-zone.com/support/download/mouse-driver.exe", "Pobierz sterownik"),
        link("https://pl.genesis-zone.com/kontakt", "Kontakt")
      ],
      buttons: [button("Do porownania", "https://pl.genesis-zone.com/kategoria/myszki")]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Genesis" &&
      !hasSignal(result, "ecommerce-possible-dropshipping") &&
      !result.smartReview.importantRiskSignals.some((item) => item.severity === "critical" || item.id === "browser-executable-download") &&
      result.smartReview.suggestedScore >= 80
  },
  {
    name: "Apollo category filters are not sensitive forms",
    snapshot: page("https://www.apollo.pl/urzadzenia-peryferyjne/myszki/", "apollo.pl infolinia e-mail sklep@apollo.pl Darmowa dostawa Myszki Urzadzenia peryferyjne Polecany Promocja Bestseller Nowosc Cena 49,00 zl Do koszyka", {
      links: [
        link("https://www.apollo.pl/regulamin", "Regulamin"),
        link("https://www.apollo.pl/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://www.apollo.pl/zwroty", "Zwroty"),
        link("https://www.apollo.pl/dostawa", "Dostawa")
      ],
      forms: [{
        action: "https://www.apollo.pl/urzadzenia-peryferyjne/myszki/",
        isHttpsAction: true,
        method: "get",
        selector: "form.filters",
        fields: [
          { type: "checkbox", name: "promocja", label: "Promocja" },
          { type: "checkbox", name: "polecany", label: "Polecany" },
          { type: "checkbox", name: "bestseller", label: "Bestseller" }
        ],
        isSensitive: false,
        nearbyText: "Filtry Promocja Polecany Bestseller Nowosc"
      }],
      buttons: [button("Do koszyka", "https://www.apollo.pl/koszyk")]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Apollo" &&
      result.pageType.type === "ecommerce" &&
      !hasSignal(result, "ai-context-sensitive-data-mismatch") &&
      !hasSignal(result, "visual-fake-alert-style") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "NVIDIA official software download is caution, not high risk",
    snapshot: page("https://www.nvidia.com/en-us/software/nvidia-app/", "NVIDIA App GeForce Game Ready Studio Drivers Download Now Learn More official software", {
      links: [
        link("https://www.nvidia.com/en-us/software/nvidia-app/download/nvidia-app.exe", "Download Now"),
        link("https://www.nvidia.com/en-us/support/", "Support")
      ]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "NVIDIA" &&
      hasSignal(result, "browser-official-download-caution") &&
      hasSignal(result, "links-official-download-caution") &&
      !result.smartReview.importantRiskSignals.some((item) => item.id === "browser-executable-download") &&
      result.smartReview.suggestedScore >= 80
  },
  {
    name: "Epic Games free games is official digital store",
    snapshot: page("https://store.epicgames.com/free-games", "Epic Games Store Pomoc techniczna Darmowe gry Pobieraj co tydzien darmowa gre w Epic Games Store Wyszukaj w sklepie Odkryj Przegladaj Aktualnosci", {
      links: [
        link("https://store.epicgames.com/free-games", "Darmowe gry"),
        link("https://store.epicgames.com/pl/help", "Pomoc techniczna")
      ]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Epic Games" &&
      !hasSignal(result, "company-customer-disclosure-weak") &&
      !hasSignal(result, "ecommerce-return-missing") &&
      !hasSignal(result, "ecommerce-delivery-missing") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "Iiyama shop technical seed field is not wallet recovery",
    snapshot: page("https://iiyama-sklep.pl/11-monitory-wielkoformatowe", "iiyama sklep Monitory wielkoformatowe Monitory dla graczy biurowe dotykowe Tablice interaktywne Filtry Cena Przekatna wyswietlacze produkt sklep", {
      links: [
        link("https://iiyama-sklep.pl/regulamin", "Regulamin"),
        link("https://iiyama-sklep.pl/zwroty", "Zwroty"),
        link("https://iiyama-sklep.pl/dostawa", "Dostawa")
      ],
      forms: [{
        action: "https://iiyama-sklep.pl/11-monitory-wielkoformatowe",
        isHttpsAction: true,
        method: "get",
        selector: "form.filters",
        fields: [
          { type: "hidden", name: "seed", label: "" },
          { type: "search", name: "search_query", label: "Znajdz monitor" }
        ],
        isSensitive: false,
        nearbyText: "Filtry Cena Przekatna 105 22 24"
      }]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "iiyama-sklep" &&
      !hasSignal(result, "forms-seed-phrase") &&
      !hasSignal(result, "browser-crypto-wallet-trap") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "Gerlach shop technical seed field is not wallet recovery",
    snapshot: page("https://gerlach.pl/sztucce", "Gerlach produkty przepisy swiat marki B2B odkryj nasze kategorie sztucce noze kuchenne garnki patelnie porcelana szklo ogrod promocja produkt sklep", {
      links: [
        link("https://gerlach.pl/regulamin", "Regulamin"),
        link("https://gerlach.pl/zwroty", "Zwroty"),
        link("https://gerlach.pl/dostawa", "Dostawa"),
        link("https://gerlach.pl/kontakt", "Kontakt")
      ],
      forms: [{
        action: "https://gerlach.pl/sztucce",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [
          { type: "hidden", name: "seed", label: "" },
          { type: "search", name: "q", label: "wyszukaj produkt" }
        ],
        isSensitive: false,
        nearbyText: "wyszukaj produkt"
      }]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Gerlach" &&
      !hasSignal(result, "forms-seed-phrase") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "Coral Travel is travel business, not risky ecommerce",
    snapshot: page("https://coraltravel.pl/", "Coral Travel last minute lato 2026 zima kierunki oferta blog Dokad Termin wylotu Skad promocja wakacje biuro podrozy kontakt telefon", {
      links: [
        link("https://coraltravel.pl/warunki-uczestnictwa", "Warunki uczestnictwa"),
        link("https://coraltravel.pl/polityka-prywatnosci", "Polityka prywatnosci"),
        link("https://coraltravel.pl/kontakt", "Kontakt")
      ],
      forms: [{
        action: "https://coraltravel.pl/wyszukaj",
        isHttpsAction: true,
        method: "get",
        selector: "form.search",
        fields: [
          { type: "text", name: "destination", label: "Dokad" },
          { type: "text", name: "date", label: "Termin wylotu" },
          { type: "text", name: "from", label: "Skad" }
        ],
        isSensitive: false,
        nearbyText: "Dokad Termin wylotu Skad Dowolne"
      }]
    }),
    expect: (result) =>
      result.securityContext.platformContext.officialPlatform === "Coral Travel" &&
      !hasSignal(result, "ecommerce-return-missing") &&
      !hasSignal(result, "ecommerce-delivery-missing") &&
      result.smartReview.suggestedScore >= 85
  },
  {
    name: "X-News login is not banking from generic bank wording",
    snapshot: page("https://x-news.pl/login", "x-news o nas produkcja realizacja wspolpraca kontakt Gorace tematy Najwyzsza jakosc video materialy wideo bank zdjec", {
      forms: [{
        action: "https://x-news.pl/login",
        isHttpsAction: true,
        method: "post",
        selector: "form.login",
        fields: [
          { type: "text", name: "login", label: "Login" },
          { type: "password", name: "password", label: "Haslo" }
        ],
        isSensitive: true,
        nearbyText: "Logowanie do panelu klienta"
      }]
    }),
    expect: (result) =>
      result.pageType.type === "login" &&
      !hasSignal(result, "banking-financial-page-unofficial-domain") &&
      !result.securityContext.sensitiveCategories.includes("banking") &&
      result.smartReview.suggestedScore >= 45
  },
  {
    name: "unknown download page",
    snapshot: page("https://download.example.com/", "Pobierz download installer", { links: [link("https://download.example.com/tool.exe", "download exe")] }),
    expect: (result) => hasSignal(result, "links-executable-download")
  },
  {
    name: "HTTPS mixed content",
    snapshot: page("https://example.com/", "Normal page", { resources: [{ url: "http://cdn.example.com/app.js", type: "script" }] }),
    expect: (result) => hasSignal(result, "connection-mixed-content")
  },
  {
    name: "punycode domain",
    snapshot: page("https://xn--pypal-4ve.com/", "PayPal login bank password", { forms: [passwordForm("https://xn--pypal-4ve.com/post")] }),
    expect: (result) => hasSignal(result, "typo-punycode-domain")
  },
  {
    name: "shortened payment link",
    snapshot: page("https://store.example.com/", "checkout payment", { links: [link("https://bit.ly/pay-now", "pay now")] }),
    expect: (result) => hasSignal(result, "links-shortener-detected")
  },
  {
    name: "privacy sanitizer masks sensitive data",
    snapshot: page("https://privacy.example/", "Kontakt jan@example.com tel +48 600 700 800 PESEL 90010112345 karta 4111 1111 1111 1111 kod BLIK 123456 CVV 123 haslo tajne"),
    expect: () => {
      const sanitized = sanitizeText("jan@example.com +48 600 700 800 PESEL 90010112345 karta 4111 1111 1111 1111 kod BLIK 123456 CVV 123 haslo tajne");
      return sanitized.includes("[EMAIL]") &&
        sanitized.includes("[PHONE]") &&
        sanitized.includes("[PESEL]") &&
        sanitized.includes("[CARD_NUMBER]") &&
        sanitized.includes("[BLIK_CODE]") &&
        sanitized.includes("[CVV]") &&
        sanitized.includes("[PASSWORD]");
    }
  }
];

const results = cases.map((testCase) => {
  const result = scan(testCase.snapshot);
  const pass = testCase.expect(result);
  return { name: testCase.name, pass, summary: summarize(result) };
});

console.log(JSON.stringify(results, null, 2));

const failed = results.filter((item) => !item.pass);
if (failed.length) {
  throw new Error(`Failed cases: ${failed.map((item) => item.name).join(", ")}`);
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

function passwordForm(action) {
  return {
    action,
    isHttpsAction: action.startsWith("https://"),
    method: "post",
    selector: "form.login",
    fields: [
      { type: "text", name: "login", label: "login" },
      { type: "password", name: "password", label: "password" }
    ],
    isSensitive: true,
    nearbyText: "login password account"
  };
}

function link(href, text) {
  return { href, hostname: new URL(href).hostname, external: true, text, selector: "a.test", isVisuallyTiny: false };
}

function button(text, href) {
  return { text, href, hostname: new URL(href).hostname, external: false, selector: "button.test" };
}

function domainIntel(rootDomain, ageDays, registrantName = "", registrar = "") {
  return {
    checked: true,
    rootDomain,
    registeredAt: new Date(Date.now() - ageDays * 86400000).toISOString(),
    ageDays,
    registrantName,
    registrantHidden: !registrantName,
    registrar,
    source: "RDAP"
  };
}

function scan(snapshot) {
  const analyzerResult = runAnalyzers(snapshot);
  const groupedSignals = onlySignalGroups(analyzerResult);
  const scoring = scoreSignals(groupedSignals, analyzerResult.pageType);
  const allSignals = Object.values(groupedSignals).flat();
  const result = { pageType: analyzerResult.pageType, aiContext: analyzerResult.aiContext, securityContext: analyzerResult.securityContext, groupedSignals, scoring, allSignals, snapshot };
  return { ...result, smartReview: createSmartReview(result, "pl") };
}

function hasSignal(result, idPrefix) {
  return result.allSignals.some((item) => item.id.startsWith(idPrefix));
}

function summarize(result) {
  return {
    context: result.pageType.type,
    score: result.scoring.score,
    smartScore: result.smartReview.suggestedScore,
    smartContext: result.smartReview.contextLabel,
    status: result.scoring.status,
    layers: result.scoring.layers,
    topRisk: result.scoring.explainability.topRisks[0]?.title,
    totalSignals: result.allSignals.length
  };
}
