const DICT = {
  connectionNotSecureSensitive: {
    en: "Connection is not secure for sensitive actions.",
    pl: "Polaczenie nie jest bezpieczne dla dzialan wrazliwych."
  },
  httpsNotProof: {
    en: "This page uses HTTPS, but HTTPS alone does not prove the site is legitimate.",
    pl: "Strona uzywa HTTPS, ale sama klodka nie oznacza, ze strona jest prawdziwa."
  },
  fakeBankDomain: {
    en: "Possible fake banking domain",
    pl: "Mozliwa falszywa domena bankowa"
  },
  fakeBankDomainExplanation: {
    en: "The domain contains the name of a known bank but is not listed as an official banking domain.",
    pl: "Domena zawiera nazwe znanego banku, ale nie znajduje sie na liscie oficjalnych domen."
  },
  fakeBankRecommendation: {
    en: "Do not enter login, SMS, BLIK or card details. Open your bank by typing the address manually.",
    pl: "Nie wpisuj loginu, hasla, kodu SMS, BLIK ani danych karty. Otworz bank, wpisujac adres recznie."
  },
  officialDomain: {
    en: "Official domain detected",
    pl: "Wykryto oficjalna domene"
  },
  suspiciousRedirect: {
    en: "Suspicious redirect parameter detected",
    pl: "Wykryto podejrzany parametr przekierowania"
  },
  sensitiveSeedPhrase: {
    en: "Wallet recovery phrase requested",
    pl: "Strona prosi o fraze odzyskiwania portfela"
  },
  riskyDownload: {
    en: "Risky executable download link",
    pl: "Ryzykowny link do pliku wykonywalnego"
  },
  shortenedPaymentLink: {
    en: "Shortened link used near login or payment",
    pl: "Skrocony link uzyty przy logowaniu lub platnosci"
  }
};

export function t(key, lang = "en") {
  return DICT[key]?.[lang] || DICT[key]?.en || key;
}

