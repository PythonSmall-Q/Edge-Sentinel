import type { AiVerdict, IpFeatures } from "./types";
import { log, logError } from "./config";

const DEFAULT_MODEL = "@cf/openai/gpt-oss-20b";

const SYSTEM_PROMPT = [
  "You are a security analyst for a Cloudflare-fronted website. Judge whether the given IP",
  "shows malicious behavior based on its aggregated request features.",
  "",
  "Strong signals of scanning, brute-force, or resource abuse:",
  "- Frequent 404 responses (notFoundCount) or 429 rate-limit responses (rateLimitedCount),",
  "  especially when they dominate the IP's traffic (high failedRatio).",
  "- Hits on well-known probe paths such as /wp-admin, /.env, /phpmyadmin, /etc/passwd,",
  "  /xmlrpc.php (reflected in probeHits).",
  "- High path dispersion: many distinctPaths for a single source, typical of a scanner",
  "  crawling for vulnerabilities.",
  "- Empty, generic, or anomalous user agents (uaSuspicious), or obvious tool user agents",
  "  (curl, python-requests, sqlmap, nikto, etc.).",
  "",
  "Non-malicious patterns you must respect:",
  "- A high-volume IP whose requests are almost all normal 200 responses (low failedRatio,",
  "  zero probeHits) must NOT be judged malicious, no matter how large lowerBoundCount is.",
  "  Volume alone is not malice.",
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

// Workers AI JSON-mode output arrives either as { response: "<json string>" }
// or as the parsed object directly, depending on model/binding version.
function extractRaw(result: unknown): unknown {
  if (result === null || typeof result !== "object") return result;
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
