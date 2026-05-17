import { signal } from "../core/signal.js";

const PRESSURE_PATTERNS = [
  { id: "urgency", regex: /\b(tylko dzisiaj|tylko teraz|ostatnia szansa|dzialaj teraz|pospiesz sie|natychmiast|final warning|urgent|verify now|only today|last chance)\b/gi, label: "presja czasu" },
  { id: "fear", regex: /\b(konto zostanie zablokowane|konto wygasa|account suspended|account will be blocked|paczka wroci|przesylka zostanie zwrocona|kurier czeka)\b/gi, label: "presja strachu" },
  { id: "scarcity", regex: /\b(zostaly?\s+\d+\s+szt|ostatnie\s+\d+|limited offer|limited stock|konczy sie za)\b/gi, label: "sztuczna ograniczoność" }
];

export function analyzeEmotionalPressure(snapshot, context = {}) {
  const text = `${snapshot.title || ""} ${snapshot.text || ""} ${(snapshot.buttons || []).map((item) => item.text || "").join(" ")}`;
  const folded = fold(text);
  const hits = PRESSURE_PATTERNS.flatMap((pattern) =>
    [...folded.matchAll(pattern.regex)].map((match) => ({ ...pattern, evidence: match[0] }))
  );
  const countdowns = (snapshot.elements || []).filter((item) => /countdown|timer|odlicz|time-left|deadline/i.test(`${item.className || ""} ${item.id || ""} ${item.text || ""}`));
  const sensitive = (context.sensitiveCategories || []).some((item) => ["payment", "banking", "financial", "login"].includes(item)) || ["checkout", "login"].includes(context.pageType?.type);
  const ecommerce = ["ecommerce", "checkout"].includes(context.pageType?.type);

  if (!hits.length && !countdowns.length) return [];

  const strong = hits.length + countdowns.length >= 3 || sensitive;
  return [
    signal({
      id: `social-pressure-${hits[0]?.id || "countdown"}`,
      category: "socialEngineeringSignals",
      type: strong && sensitive ? "danger" : "warning",
      severity: strong && sensitive ? "high" : ecommerce ? "medium" : "low",
      scoreImpact: strong && sensitive ? -14 : ecommerce ? -7 : -2,
      title: "Wykryto presję decyzyjną",
      shortExplanation: sensitive
        ? "Strona łączy presję z logowaniem albo płatnością, więc warto przerwać i sprawdzić adres."
        : "Strona używa pilności lub ograniczeń. To nie jest dowód scamu, ale może wpływać na decyzję.",
      evidence: hits.slice(0, 4).map((item) => item.evidence).join(", ") || countdowns[0]?.text || "licznik czasu",
      selector: countdowns[0]?.selector || "",
      confidence: sensitive ? 0.78 : 0.58,
      recommendation: sensitive ? "Nie działaj pod presją. Otwórz usługę ręcznie i sprawdź komunikat u źródła." : "Podejmij decyzję spokojnie i sprawdź warunki przed kliknięciem.",
      whyItMatters: "Scamy często łączą presję czasu z płatnością, kodem SMS/BLIK albo logowaniem.",
      layer: "socialEngineeringTrust"
    })
  ];
}

function fold(value = "") {
  return String(value)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}
