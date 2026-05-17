import http from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";

loadDotEnv();

const PORT = Number(process.env.AI_PROXY_PORT || 8787);
const OPENAI_API_KEY = process.env.OPENAI_API_KEY;
const OPENAI_MODEL = process.env.OPENAI_MODEL || "gpt-5-mini";

const server = http.createServer(async (request, response) => {
  setCors(response);

  if (request.method === "OPTIONS") {
    response.writeHead(204);
    response.end();
    return;
  }

  if (request.method === "GET" && request.url === "/health") {
    sendJson(response, 200, { ok: true, hasKey: Boolean(OPENAI_API_KEY), model: OPENAI_MODEL });
    return;
  }

  if (request.method !== "POST" || request.url !== "/api/ai-review") {
    sendJson(response, 404, { error: "Not found" });
    return;
  }

  if (!OPENAI_API_KEY) {
    sendJson(response, 400, { error: "Missing OPENAI_API_KEY in .env" });
    return;
  }

  try {
    const payload = await readJson(request);
    const review = await createAiReview(payload);
    sendJson(response, 200, review);
  } catch (error) {
    sendJson(response, 500, { error: error?.message || "AI review failed" });
  }
});

server.listen(PORT, () => {
  console.log(`LegitLens AI proxy running on http://localhost:${PORT}`);
  console.log(`Model: ${OPENAI_MODEL}`);
});

async function createAiReview(payload) {
  const response = await fetch("https://api.openai.com/v1/responses", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${OPENAI_API_KEY}`
    },
    body: JSON.stringify({
      model: OPENAI_MODEL,
      instructions: buildInstructions(payload?.lang),
      input: JSON.stringify({
        request: "Return json object only.",
        scan: minimizePayload(payload)
      }),
      text: {
        format: {
          type: "json_object"
        }
      }
    })
  });

  const data = await response.json();
  if (!response.ok) {
    throw new Error(data?.error?.message || `OpenAI API error ${response.status}`);
  }

  const outputText = data.output_text || extractOutputText(data);
  if (!outputText) throw new Error("OpenAI returned an empty response");

  try {
    return JSON.parse(outputText);
  } catch {
    throw new Error("OpenAI returned non-JSON output");
  }
}

function buildInstructions(lang = "pl") {
  const language = lang === "en" ? "English" : "Polish";
  return `
You are LegitLens AI Review, a cautious website trust analyst.
Use only the provided local scan data. Do not claim that you verified the domain externally.
Your job is to interpret context, reduce false positives, and identify the truly important risks.

Rules:
- Security-critical evidence wins over general context.
- Fake banking/payment/login domains, password forms, card fields, HTTP sensitive forms, raw IP login links, executable downloads and seed phrase requests must stay severe.
- Do not over-penalize normal news, portfolio, blogs, documentation or community pages for uppercase navigation, generic legal-data absence, passive mixed images, or normal internal links.
- E-commerce should require seller identity, return/delivery/payment clarity, but do not call it scam without strong evidence.
- If the link destination matches the same root domain or normal platform behavior, do not treat it as a key risk.
- Separate "site trust" from "content/link risk".
- Be concise and practical.

Return json only in ${language}.
Schema:
{
  "contextLabel": "short page type",
  "contextConfidence": 0.0,
  "suggestedScore": 0,
  "verdict": "Looks safe | Be careful | High risk",
  "summary": "one short sentence",
  "importantRisks": ["max 3 real risks"],
  "falsePositiveNotes": ["max 2 things that should not strongly lower score"],
  "manualChecks": ["max 3 checks user should do"],
  "finalRecommendation": "one concrete next step"
}
`;
}

function minimizePayload(payload = {}) {
  const localSignals = Array.isArray(payload.signals) ? payload.signals : [];
  return {
    lang: payload.lang || "pl",
    url: payload.url,
    hostname: payload.hostname,
    localPageType: payload.pageType,
    localScore: payload.score,
    localStatus: payload.status,
    layers: payload.layers,
    domainStatus: payload.domainStatus,
    topRisks: localSignals
      .filter((item) => item.type === "warning" || item.type === "danger")
      .slice(0, 12)
      .map(minimizeSignal),
    positives: localSignals
      .filter((item) => item.type === "positive")
      .slice(0, 8)
      .map(minimizeSignal),
    pageFacts: payload.pageFacts,
    sampleText: String(payload.sampleText || "").slice(0, 1200)
  };
}

function minimizeSignal(item) {
  return {
    id: item.id,
    category: item.category,
    type: item.type,
    severity: item.severity,
    scoreImpact: item.scoreImpact,
    title: item.title,
    explanation: item.shortExplanation,
    evidence: item.evidence,
    confidence: item.confidence
  };
}

function extractOutputText(data) {
  return (data.output || [])
    .flatMap((item) => item.content || [])
    .filter((item) => item.type === "output_text" || item.type === "text")
    .map((item) => item.text)
    .join("\n")
    .trim();
}

function readJson(request) {
  return new Promise((resolveJson, reject) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk;
      if (body.length > 200_000) {
        request.destroy();
        reject(new Error("Request body too large"));
      }
    });
    request.on("end", () => {
      try {
        resolveJson(JSON.parse(body || "{}"));
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    request.on("error", reject);
  });
}

function sendJson(response, statusCode, data) {
  response.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(data));
}

function setCors(response) {
  response.setHeader("Access-Control-Allow-Origin", "*");
  response.setHeader("Access-Control-Allow-Headers", "Content-Type");
  response.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
}

function loadDotEnv() {
  const envPath = resolve(process.cwd(), ".env");
  if (!existsSync(envPath)) return;

  const lines = readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const index = trimmed.indexOf("=");
    if (index === -1) continue;
    const key = trimmed.slice(0, index).trim();
    const value = trimmed.slice(index + 1).trim().replace(/^["']|["']$/g, "");
    if (key && !process.env[key]) process.env[key] = value;
  }
}
