(() => {
  const TRUSTED_HOSTS = [
    "google.com", "wikipedia.org", "youtube.com", "youtu.be", "chatgpt.com", "openai.com",
    "github.com", "reddit.com", "twitch.tv", "allegro.pl", "olx.pl", "vinted.pl",
    "inpost.pl", "dpd.com.pl", "dhl.com", "orlenpaczka.pl", "mbank.pl", "ipko.pl",
    "pkobp.pl", "pekao.com.pl", "santander.pl", "ing.pl", "aliorbank.pl",
    "bankmillennium.pl", "velobank.pl", "payu.pl", "przelewy24.pl", "p24.pl",
    "tpay.com", "paypal.com", "kaufland.pl", "aliexpress.com", "amazon.pl"
  ];

  const BRAND_DOMAINS = {
    inpost: ["inpost.pl"],
    olx: ["olx.pl"],
    allegro: ["allegro.pl"],
    vinted: ["vinted.pl"],
    blik: ["blik.com"],
    mbank: ["mbank.pl"],
    pko: ["ipko.pl", "pkobp.pl", "pko.bp.pl"],
    ing: ["ing.pl", "ingbank.pl"],
    pekao: ["pekao.com.pl"],
    santander: ["santander.pl", "centrum24.pl"],
    payu: ["payu.pl", "payu.com"],
    przelewy24: ["przelewy24.pl", "p24.pl"],
    dhl: ["dhl.com"],
    dpd: ["dpd.com.pl", "dpd.com"],
    orlen: ["orlenpaczka.pl"]
  };

  const host = location.hostname.toLowerCase().replace(/^www\./, "");
  if (!/^https?:$/.test(location.protocol)) return;
  if (isTrustedHost(host)) {
    safeSend({ type: "LEGITLENS_CLEAR_RISK", hostname: host });
    return;
  }

  const text = fold(document.body?.innerText || "");
  const forms = [...document.forms].slice(0, 40);
  const formText = fold(forms.map((form) => {
    const fields = [...form.querySelectorAll("input, select, textarea")]
      .map((field) => `${field.type || ""} ${field.name || ""} ${field.id || ""} ${field.placeholder || ""} ${field.getAttribute("aria-label") || ""}`)
      .join(" ");
    return `${form.innerText || ""} ${form.action || ""} ${fields}`;
  }).join(" "));

  const source = `${fold(host)} ${text.slice(0, 18000)} ${formText}`;
  const mentionedBrands = Object.entries(BRAND_DOMAINS)
    .filter(([brand, domains]) => !domains.some((domain) => host === domain || host.endsWith(`.${domain}`)) && source.includes(brand));

  const hasPassword = /password|haslo|hasło|logowanie|zaloguj/.test(formText);
  const hasCard = /card|karta|numer karty|cvv|cvc|expiry|data waznosci|data ważności/.test(formText);
  const hasCode = /kod.{0,12}(blik|sms)|blik.{0,35}(kod|podaj|potwierdz|potwierdź)|2fa|jednorazowy/.test(formText);
  const hasSensitiveForm = forms.length > 0 && (hasPassword || hasCard || hasCode || /pesel|iban|dowod|dowód|seed phrase|private key|recovery phrase/.test(formText));
  const hasSmallSurcharge = /doplat|dopłać|doplac|1,99|2,99|niedoplat|brakuje.{0,40}oplat|opłac/.test(source);
  const hasCourierFlow = /pacz|przesyl|przesył|kurier|odbior|odbiór|dostaw|etykiet/.test(source);
  const hasMarketplaceFlow = /olx|vinted|allegro|kupujacy|kupujący|sprzedajacy|sprzedający|odbior pieniedzy|odbiór pieniędzy|poza platforma/.test(source);
  const hasBankFlow = /bank|konto|blokad|weryfikac|autoryzac|login|haslo|hasło/.test(source);
  const hasPressure = /pilne|natychmiast|konto.{0,30}zablok|ostatnia szansa|potwierdz teraz|verify now|account suspended|paczka.{0,30}czeka/.test(source);

  const reasons = [];
  if (location.protocol === "http:" && hasSensitiveForm) reasons.push("Dane wrażliwe przez HTTP");
  if (mentionedBrands.length && hasSensitiveForm) reasons.push("Marka i formularz na nieoficjalnej domenie");
  if (hasCourierFlow && hasSmallSurcharge && (hasCard || hasCode)) reasons.push("Dopłata kurierska z danymi płatniczymi");
  if (hasMarketplaceFlow && hasCode && hasSensitiveForm) reasons.push("Kod BLIK/SMS poza bezpiecznym flow platformy");
  if (hasBankFlow && hasPassword && mentionedBrands.length) reasons.push("Logowanie bankowe na nieoficjalnej domenie");
  if (hasPressure && hasSensitiveForm && mentionedBrands.length) reasons.push("Presja i prośba o dane wrażliwe");

  const critical = reasons.length >= 2 || (hasSensitiveForm && mentionedBrands.length && (hasCard || hasCode || hasPassword));
  if (!critical) {
    safeSend({ type: "LEGITLENS_CLEAR_RISK", hostname: host });
    return;
  }

  const cooldownKey = `legitlens-critical:${host}`;
  if (sessionStorage.getItem(cooldownKey)) return;
  sessionStorage.setItem(cooldownKey, "1");

  safeSend({
    type: "LEGITLENS_CRITICAL_RISK",
    hostname: host,
    reason: reasons[0] || "Wysokie ryzyko"
  });

  function isTrustedHost(value) {
    return TRUSTED_HOSTS.some((trusted) => value === trusted || value.endsWith(`.${trusted}`));
  }

  function fold(value) {
    return String(value || "")
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .toLowerCase();
  }

  function safeSend(payload) {
    try {
      const response = chrome.runtime.sendMessage(payload);
      if (response?.catch) response.catch(() => {});
    } catch {
      // The page can outlive the extension context during reloads.
    }
  }
})();
