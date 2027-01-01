import { cfApi, SubrequestBudgetError } from "./cf";
import { log, logError } from "./config";
import type { AsnType } from "./types";

const CACHE_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days

const KNOWN_TYPES: ReadonlySet<string> = new Set([
  "ACCESS_ISP",
  "HOSTING_CLOUD_CONTENT",
  "ORGANIZATION",
]);

interface AsnCacheRow {
  asn_type: string;
  fetched_at: number;
}

// Candidate keys for the AS classification field in the Radar response.
const TYPE_KEYS = ["type", "asnType", "asn_type", "category"] as const;

function normalizeAsnType(value: unknown): AsnType {
  if (typeof value !== "string") return "UNKNOWN";
  const upper = value.trim().toUpperCase();
  return KNOWN_TYPES.has(upper) ? (upper as AsnType) : "UNKNOWN";
}

// Pull the classification out of the Radar entity payload. The API shape has
// shifted over time, so probe a few plausible keys on the result and on one
// nested object level.
function extractAsnType(result: unknown): AsnType {
  if (result === null || typeof result !== "object") return "UNKNOWN";
  const containers: Record<string, unknown>[] = [result as Record<string, unknown>];
  for (const value of Object.values(result as Record<string, unknown>)) {
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      containers.push(value as Record<string, unknown>);
    }
  }
  for (const container of containers) {
    for (const key of TYPE_KEYS) {
      const parsed = normalizeAsnType(container[key]);
      if (parsed !== "UNKNOWN") return parsed;
    }
  }
  return "UNKNOWN";
}

async function upsertCache(env: Env, asn: number, asnType: AsnType): Promise<void> {
  await env.DB.prepare(
    "INSERT OR REPLACE INTO asn_cache (asn, asn_type, fetched_at) VALUES (?, ?, ?)",
  )
    .bind(asn, asnType, Math.floor(Date.now() / 1000))
    .run();
}

// Classify an ASN via D1 cache (7-day TTL), falling back to the Radar API.
// Manually inserted asn_cache rows act as operator overrides. Never throws:
// any Radar failure resolves to "UNKNOWN" so uncertain ASNs are not excluded.
export async function getAsnType(env: Env, asn: number): Promise<AsnType> {
  const now = Math.floor(Date.now() / 1000);

  const cached = await env.DB.prepare(
    "SELECT asn_type, fetched_at FROM asn_cache WHERE asn = ?",
  )
    .bind(asn)
    .first<AsnCacheRow>();

  if (cached !== null && now - cached.fetched_at < CACHE_TTL_SECONDS) {
    const asnType = normalizeAsnType(cached.asn_type);
    log("asn_cache_hit", { asn, asnType });
    return asnType;
  }

  try {
    const result = await cfApi<unknown>(env, `/radar/entities/asns/${asn}`);
    const asnType = extractAsnType(result);
    await upsertCache(env, asn, asnType);
    log("asn_classified", { asn, asnType });
    return asnType;
  } catch (err) {
    if (err instanceof SubrequestBudgetError) throw err;
    logError("asn_radar_failed", err, { asn });
    return "UNKNOWN";
  }
}
