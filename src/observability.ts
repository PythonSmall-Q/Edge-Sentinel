import { cfApi } from "./cf";
import { log, logError } from "./config";
import type { TelemetryIpCount } from "./types";

type FieldType = "string" | "number" | "boolean";

interface TelemetryKey {
  key: string;
  type: FieldType;
}

interface TelemetryQueryBody {
  queryId: string;
  view: "calculations";
  chartType: "aggregate";
  limit: number;
  timeframe: { from: number; to: number };
  parameters: {
    datasets: string[];
    calculations: Array<{ operator: "count"; alias: string }>;
    groupBys: Array<{ type: FieldType; value: string }>;
    filters: Array<{
      kind: "group";
      filterCombination: "or";
      filters: Array<{
        key: string;
        operation: "eq";
        type: FieldType;
        value: number;
      }>;
    }>;
    orderBy: { value: string; order: "desc" };
  };
}

interface CalculationAggregate {
  count?: number;
  value?: number;
  groups?: Array<{ key: string; value: unknown }>;
}

interface TelemetryQueryResult {
  calculations?: Array<{
    calculation?: string;
    alias?: string;
    aggregates?: CalculationAggregate[];
  }>;
}

const STATUS_KEY_PREFERENCE = ["$metadata.statusCode", "$workers.event.status"];
const IP_KEY_PATTERNS = [/clientip$/i, /(^|\.)ip$/i];

function selectField(
  keys: TelemetryKey[],
  preferred: string[],
  patterns: RegExp[],
  type?: FieldType,
): TelemetryKey | undefined {
  const candidates = keys.filter((k) => (type ? k.type === type : true));
  for (const name of preferred) {
    const hit = candidates.find((k) => k.key.toLowerCase() === name.toLowerCase());
    if (hit) return hit;
  }
  for (const pattern of patterns) {
    const hit = candidates.find((k) => pattern.test(k.key));
    if (hit) return hit;
  }
  return undefined;
}

// Discover the exact status / client-IP field names in this account's
// telemetry dataset instead of guessing them (unknown keys cause HTTP 400).
async function discoverFields(
  env: Env,
  fromMs: number,
  toMs: number,
): Promise<{ status: TelemetryKey; ip: TelemetryKey }> {
  const keys = await cfApi<TelemetryKey[]>(
    env,
    `/accounts/${env.ACCOUNT_ID}/workers/observability/telemetry/keys`,
    {
      method: "POST",
      body: JSON.stringify({
        datasets: ["cloudflare-workers"],
        from: fromMs,
        to: toMs,
        limit: 1000,
      }),
    },
  );
  const list = Array.isArray(keys) ? keys : [];
  const status = selectField(list, STATUS_KEY_PREFERENCE, [/status(code)?$/i], "number");
  const ip = selectField(list, [], IP_KEY_PATTERNS, "string");
  if (!status || !ip) {
    const available = list.map((k) => k.key).slice(0, 30).join(", ");
    throw new Error(
      `telemetry field discovery failed (status=${status?.key ?? "missing"}, ip=${ip?.key ?? "missing"}); available keys: ${available}`,
    );
  }
  return { status, ip };
}

function buildQueryBody(
  fromMs: number,
  toMs: number,
  status: TelemetryKey,
  ip: TelemetryKey,
): TelemetryQueryBody {
  return {
    queryId: `edge-sentinel-404-429-${Date.now()}`,
    view: "calculations",
    chartType: "aggregate",
    limit: 2000,
    timeframe: { from: fromMs, to: toMs },
    parameters: {
      datasets: ["cloudflare-workers"],
      calculations: [{ operator: "count", alias: "requests" }],
      groupBys: [
        { type: status.type, value: status.key },
        { type: ip.type, value: ip.key },
      ],
      filters: [
        {
          kind: "group",
          filterCombination: "or",
          filters: [
            { key: status.key, operation: "eq", type: status.type, value: 404 },
            { key: status.key, operation: "eq", type: status.type, value: 429 },
          ],
        },
      ],
      orderBy: { value: "requests", order: "desc" },
    },
  };
}

function asFiniteNumber(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value !== "") {
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function extractAggregates(
  result: TelemetryQueryResult,
  statusKey: string,
  ipKey: string,
): TelemetryIpCount[] {
  const out: TelemetryIpCount[] = [];
  for (const calc of result.calculations ?? []) {
    for (const agg of calc.aggregates ?? []) {
      const groupValues = new Map((agg.groups ?? []).map((g) => [g.key, g.value]));
      const clientIP = groupValues.get(ipKey);
      const status = asFiniteNumber(groupValues.get(statusKey));
      const count = asFiniteNumber(agg.count) ?? asFiniteNumber(agg.value);
      if (
        typeof clientIP === "string" &&
        clientIP !== "" &&
        status !== null &&
        count !== null &&
        count > 0
      ) {
        out.push({ clientIP, status, count });
      }
    }
  }
  return out;
}

// Supplementary 404/429 source from account-level Workers Observability
// telemetry. Never throws: any failure is logged and an empty list returned.
export async function queryFailedTelemetry(
  env: Env,
  start: string,
  end: string,
): Promise<TelemetryIpCount[]> {
  try {
    const fromMs = Date.parse(start);
    const toMs = Date.parse(end);
    if (!Number.isFinite(fromMs) || !Number.isFinite(toMs) || fromMs >= toMs) {
      throw new Error(`invalid telemetry timeframe: ${start}..${end}`);
    }

    const { status, ip } = await discoverFields(env, fromMs, toMs);
    const body = buildQueryBody(fromMs, toMs, status, ip);
    const result = await cfApi<TelemetryQueryResult>(
      env,
      `/accounts/${env.ACCOUNT_ID}/workers/observability/telemetry/query`,
      { method: "POST", body: JSON.stringify(body) },
    );

    const rows = extractAggregates(result, status.key, ip.key);
    log("telemetry_query_ok", {
      start,
      end,
      statusKey: status.key,
      ipKey: ip.key,
      rows: rows.length,
    });
    return rows;
  } catch (err) {
    logError("telemetry_query_failed", err, { start, end });
    return [];
  }
}
