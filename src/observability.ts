import { cfApi } from "./cf";
import { log, logError } from "./config";
import type { TelemetryIpCount } from "./types";

// Workers Observability telemetry query request body (calculations view).
interface TelemetryQueryBody {
  queryId: string;
  view: "calculations";
  timeframe: { from: string; to: string };
  parameters: {
    datasets: string[];
    calculations: Array<{ operator: "count" }>;
    groupBys: string[];
    filters: Array<{
      key: string;
      operation: string;
      type: "number" | "string";
      value: unknown;
    }>;
  };
}

interface TelemetryQueryResponse {
  runId?: string;
  status?: string;
  progress?: number;
  calculationGroups?: Array<{
    keys?: Record<string, unknown>;
    calculations?: Array<{ operator?: string; value?: unknown }>;
    results?: Array<{ keys?: Record<string, unknown>; value?: unknown }>;
  }>;
}

const IP_KEY_CANDIDATES = ["clientIP", "clientIp", "client_ip", "ip"];
const STATUS_KEY_CANDIDATES = ["status", "edgeResponseStatus", "responseStatus"];

function buildQueryBody(start: string, end: string): TelemetryQueryBody {
  return {
    queryId: `edge-sentinel-404-429-${Date.now()}`,
    view: "calculations",
    timeframe: { from: start, to: end },
    parameters: {
      datasets: ["cloudflare-workers"],
      calculations: [{ operator: "count" }],
      groupBys: ["$workers.event.status", "$workers.event.clientIP"],
      filters: [
        {
          key: "$workers.event.status",
          operation: "in",
          type: "number",
          value: [404, 429],
        },
      ],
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

function asNonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

// Find the first present key among candidates in a flat record.
function pick(record: Record<string, unknown>, candidates: string[]): unknown {
  for (const key of candidates) {
    if (key in record && record[key] !== undefined && record[key] !== null) {
      return record[key];
    }
  }
  return undefined;
}

// Extract (clientIP, status, count) from a single group/row. Returns null if
// any field is missing or unparseable — partial rows are skipped, not fatal.
function extractRow(record: Record<string, unknown>): TelemetryIpCount | null {
  const ip = asNonEmptyString(pick(record, IP_KEY_CANDIDATES));
  const status = asFiniteNumber(pick(record, STATUS_KEY_CANDIDATES));
  if (ip === null || status === null) return null;
  return { clientIP: ip, status, count: 0 };
}

function readCount(value: unknown): number {
  const direct = asFiniteNumber(value);
  if (direct !== null) return direct;
  // Some shapes nest the number: { value: { count: 3 } } or { value: "3" }.
  if (typeof value === "object" && value !== null) {
    const nested = asFiniteNumber((value as Record<string, unknown>).count);
    if (nested !== null) return nested;
  }
  return 0;
}

// Walk the response tolerantly: the exact envelope is not guaranteed, so
// accept any array of objects that carries an ip key plus a status key, and
// take the count from an adjacent `count` / `value` / `calculations` field.
function extractRows(json: unknown): TelemetryIpCount[] {
  const out: TelemetryIpCount[] = [];
  const seen = new Set<string>();

  const push = (row: TelemetryIpCount, count: number): void => {
    if (count <= 0) return;
    const dedupeKey = `${row.clientIP}|${row.status}`;
    if (seen.has(dedupeKey)) return;
    seen.add(dedupeKey);
    row.count = count;
    out.push(row);
  };

  const visit = (node: unknown): void => {
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    if (typeof node !== "object" || node === null) return;
    const obj = node as Record<string, unknown>;

    // Shape A: { keys: {...}, calculations: [{ operator: "count", value: n }] }
    if (typeof obj.keys === "object" && obj.keys !== null) {
      const row = extractRow(obj.keys as Record<string, unknown>);
      if (row !== null) {
        const calcs = Array.isArray(obj.calculations) ? obj.calculations : [];
        let count = 0;
        for (const calc of calcs) {
          if (typeof calc === "object" && calc !== null) {
            const c = calc as Record<string, unknown>;
            if (c.operator === undefined || c.operator === "count") {
              count += readCount(c.value);
            }
          }
        }
        if (count === 0) count = readCount(obj.value);
        push(row, count);
      }
    }

    // Shape B: flat row { clientIP, status, count|value }
    if (typeof obj.keys !== "object") {
      const row = extractRow(obj);
      if (row !== null) {
        push(row, readCount(obj.count ?? obj.value ?? obj.total));
      }
    }

    // Recurse into known containers.
    for (const key of ["results", "calculationGroups", "data", "groups", "rows"]) {
      if (key in obj) visit(obj[key]);
    }
  };

  visit(json);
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
    const body = buildQueryBody(start, end);
    const result = await cfApi<TelemetryQueryResponse | unknown>(
      env,
      `/accounts/${env.ACCOUNT_ID}/workers/observability/telemetry/query`,
      { method: "POST", body: JSON.stringify(body) },
    );

    const rows = extractRows(result);
    log("telemetry_query_ok", {
      start,
      end,
      rows: rows.length,
      runId:
        typeof result === "object" && result !== null && "runId" in result
          ? (result as TelemetryQueryResponse).runId
          : undefined,
    });
    return rows;
  } catch (err) {
    logError("telemetry_query_failed", err, { start, end });
    return [];
  }
}
