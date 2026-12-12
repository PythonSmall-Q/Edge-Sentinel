import type { AiVerdict, IpFeatures } from "./types";
import { log, logError } from "./config";

const DEFAULT_MODEL = "@cf/openai/gpt-oss-20b";

const SYSTEM_PROMPT = [
  "You are a security analyst for a Cloudflare-fronted website. Judge whether the given IP",
  "shows malicious behavior based on its aggregated request features.",
  "",
  "Strong signals of scanning, brute-force, or resource abuse:",
  "- Hits on sensitive/credential/config probe paths such as .env, .git, phpinfo,",
  "  google-credentials.json, /actuator/env, .terraform, db.sql, nginx.conf, /wp-admin,",
  "  /etc/passwd (reflected in probeHits and probeSamples).",
  "- CRITICAL: many SPAs / static sites return HTTP 200 with a generic index.html for",
  "  non-existent paths (frontend fallback). Probing sensitive paths is malicious EVEN",
  "  when edgeResponseStatus is 200/3xx (probeSuccessCount > 0) — treat probeSamples as",
  "  the ground truth for what was requested, not the status code alone.",
  "- Frequent 404 responses (notFoundCount), 403/401 rejections (otherFailedCount), or",
  "  429 rate-limit responses (rateLimitedCount), especially dominating traffic.",
  "- High path dispersion: many distinctPaths for a single source, typical of a scanner",
  "  crawling for vulnerabilities.",
  "- Empty, generic, or anomalous user agents (uaSuspicious), or obvious tool user agents",
  "  (curl, python-requests, sqlmap, nikto, etc.).",
  "",
  "Non-malicious patterns you must respect:",
  "- A high-volume IP requesting normal application/static/API paths with mostly 200/304",
  "  responses, zero probeHits, and low failedRatio must NOT be judged malicious, no",
  "  matter how large lowerBoundCount is. Volume alone is not malice.",
  "- When sampleSize is small, be cautious: prefer malicious=false or a low score rather",
  "  than convicting on thin data.",
  "",
  "Score calibration: 0-39 benign, 40-69 suspicious, 70-100 clearly malicious.",
  "Set malicious=true only when the evidence supports a score >= 70.",
  "Keep the reason to one concise sentence citing the decisive evidence.",
].join("\n");

const VERDICT_SCHEMA = {
  type: "object",
  properties: {
    malicious: { type: "boolean" },
    score: { type: "integer", minimum: 0, maximum: 100 },
    reason: { type: "string" },
  },
  required: ["malicious", "score", "reason"],
  additionalProperties: false,
} as const;

function aiError(message: string): AiVerdict {
  return { malicious: false, score: 0, reason: `ai_error: ${message}` };
}

function clampScore(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)));
}

// Workers AI JSON-mode output arrives as an OpenAI-style ChatCompletion
// ({ choices: [{ message: { content } }] }) on gpt-oss and newer models, as
// { response: "<json string>" } on classic models, or as a parsed object.
function extractRaw(result: unknown): unknown {
  if (result === null || typeof result !== "object") return result;
  if ("choices" in result) {
    const choice = (result as { choices: unknown }).choices;
    if (!Array.isArray(choice) || choice.length === 0) {
      throw new Error("choices array is empty");
    }
    const first = choice[0] as { finish_reason?: unknown; message?: { content?: unknown } };
    if (first.finish_reason === "length") throw new Error("output truncated at max_tokens");
    const content = first.message?.content;
    if (typeof content === "string") {
      try {
        return JSON.parse(content);
      } catch {
        throw new Error("choices[0].message.content is not valid JSON");
      }
    }
    if (content && typeof content === "object") return content;
    throw new Error("choices[0].message.content is missing");
  }
  if ("response" in result) {
    const inner = (result as { response: unknown }).response;
    if (typeof inner === "string") {
      try {
        return JSON.parse(inner);
      } catch {
        throw new Error("response field is not valid JSON");
      }
    }
    return inner;
  }
  return result;
}

function validateVerdict(raw: unknown): AiVerdict {
  if (raw === null || typeof raw !== "object") throw new Error("verdict is not an object");
  const v = raw as Record<string, unknown>;
  if (typeof v.malicious !== "boolean") throw new Error("malicious is not a boolean");
  if (typeof v.score !== "number" || !Number.isFinite(v.score))
    throw new Error("score is not a finite number");
  if (typeof v.reason !== "string") throw new Error("reason is not a string");
  return { malicious: v.malicious, score: clampScore(v.score), reason: v.reason };
}

export async function judgeIp(env: Env, features: IpFeatures): Promise<AiVerdict> {
  const model = env.AI_MODEL || DEFAULT_MODEL;
  try {
    const result: unknown = await env.AI.run(model, {
      messages: [
        { role: "system", content: SYSTEM_PROMPT },
        { role: "user", content: JSON.stringify(features) },
      ],
      // Reasoning models spend tokens on chain-of-thought before the JSON
      // verdict; the 256-token default would truncate the output.
      max_tokens: 1024,
      response_format: {
        type: "json_schema",
        json_schema: { name: "ip_verdict", schema: VERDICT_SCHEMA },
      },
    });
    const verdict = validateVerdict(extractRaw(result));
    log("ai_verdict", {
      zoneId: features.zoneId,
      ip: features.ip,
      malicious: verdict.malicious,
      score: verdict.score,
    });
    return verdict;
  } catch (err) {
    logError("ai_verdict_failed", err, { zoneId: features.zoneId, ip: features.ip });
    return aiError(err instanceof Error ? err.message : String(err));
  }
}
