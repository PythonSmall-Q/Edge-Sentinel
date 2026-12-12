// Daily release loop: lift js_challenge Access Rules once the IP's 404/429
// volume has dropped by RELEASE_DROP_RATIO vs the stored baseline, or once
// the IP has stayed quiet for the whole RELEASE_WINDOW_DAYS window.

import { queryFailedRequests } from "./graphql";
import { queryFailedTelemetry } from "./observability";
import { deleteAccessRule } from "./rules";
import { numVar, log, logError } from "./config";
import type { IpFinding, TelemetryIpCount } from "./types";

function postVolume(
  groups: { clientIP: string; edgeResponseStatus: number; count: { lower: number } }[],
  telemetry: { clientIP: string; count: number }[],
  ip: string,
): number {
  let total = 0;
  for (const g of groups) {
    // Match the 404/429 baseline; 403s from the JS Challenge itself don't count.
    if (g.clientIP === ip && (g.edgeResponseStatus === 404 || g.edgeResponseStatus === 429)) {
      total += g.count.lower;
    }
  }
  for (const t of telemetry) {
    if (t.clientIP === ip) total += t.count;
  }
  return total;
}

async function releaseOne(
  env: Env,
  row: IpFinding,
  nowIso: string,
  nowMs: number,
  telemetryFor: (challengedAt: string) => Promise<TelemetryIpCount[]>,
): Promise<void> {
  const dropRatio = numVar(env.RELEASE_DROP_RATIO, 0.9);
  const windowDays = numVar(env.RELEASE_WINDOW_DAYS, 7);

  if (row.challenged_at === null) {
    log("release_skip_no_challenge_time", { zone_id: row.zone_id, ip: row.ip });
    return;
  }
  const challengedMs = Date.parse(row.challenged_at);
  if (Number.isNaN(challengedMs)) {
    logError("release_bad_challenged_at", new Error("unparseable challenged_at"), {
      zone_id: row.zone_id,
      ip: row.ip,
      challenged_at: row.challenged_at,
    });
    return;
  }

  const groups = await queryFailedRequests(env, row.zone_id, row.challenged_at, nowIso);
  const telemetry = await telemetryFor(row.challenged_at);
  const current = postVolume(groups, telemetry, row.ip);
  const baseline = row.baseline_failed ?? 0;

  const dropThreshold = baseline * (1 - dropRatio);
  const windowExpired = nowMs - challengedMs > windowDays * 24 * 60 * 60 * 1000;

  let reason: "drop" | "quiet-window" | null = null;
  if (current <= dropThreshold) {
    reason = "drop";
  } else if (windowExpired && current === 0) {
    reason = "quiet-window";
  }
  if (reason === null) {
    log("release_kept", {
      zone_id: row.zone_id,
      ip: row.ip,
      post_volume: current,
      baseline_failed: baseline,
      drop_threshold: dropThreshold,
    });
    return;
  }

  if (row.rule_id !== null) {
    await deleteAccessRule(env, row.zone_id, row.rule_id);
  }
  await env.DB.prepare(
    "UPDATE ip_findings SET status = 'released', released_at = ? WHERE zone_id = ? AND ip = ?",
  )
    .bind(nowIso, row.zone_id, row.ip)
    .run();
  log("ip_released", {
    zone_id: row.zone_id,
    ip: row.ip,
    reason,
    post_volume: current,
    baseline_failed: baseline,
    rule_id: row.rule_id,
  });
}

export async function runReleaseLoop(env: Env): Promise<void> {
  const nowIso = new Date().toISOString();
  const nowMs = Date.now();

  const { results } = await env.DB.prepare(
    "SELECT * FROM ip_findings WHERE status = 'challenged'",
  ).all<IpFinding>();
  log("release_loop_start", { challenged: results.length });

  // Telemetry is account-level; share one call per distinct challenged_at
  // across rows instead of re-querying for every challenged IP.
  const telemetryCache = new Map<string, Promise<TelemetryIpCount[]>>();
  const telemetryFor = (challengedAt: string): Promise<TelemetryIpCount[]> => {
    let p = telemetryCache.get(challengedAt);
    if (p === undefined) {
      p = queryFailedTelemetry(env, challengedAt, nowIso);
      telemetryCache.set(challengedAt, p);
    }
    return p;
  };

  for (const row of results) {
    try {
      await releaseOne(env, row, nowIso, nowMs, telemetryFor);
    } catch (err) {
      logError("release_row_failed", err, { zone_id: row.zone_id, ip: row.ip });
    }
  }

  // Timestamps are stored as ISO strings, so the 30-day cutoff is computed in
  // JS and compared lexicographically (ISO-8601 sorts correctly as text).
  const cutoffIso = new Date(nowMs - 30 * 24 * 60 * 60 * 1000).toISOString();
  await env.DB.prepare(
    "DELETE FROM ip_findings WHERE status = 'released' AND released_at < ?",
  )
    .bind(cutoffIso)
    .run();

  log("release_loop_done", { challenged: results.length });
}
