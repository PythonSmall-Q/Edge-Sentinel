// Daily release loop: lift js_challenge Access Rules once the IP's 404/429
// volume has dropped by RELEASE_DROP_RATIO vs the stored baseline, or once
// the IP has stayed quiet for the whole RELEASE_WINDOW_DAYS window.
//
// Each invocation processes a bounded batch, least recently checked first, so
// any number of challenged rows is covered over successive cron runs.
// Requires the ip_findings.release_checked_at column.

import { cfGraphql, SubrequestBudgetError } from "./cf";
import { deleteAccessRule } from "./rules";
import { numVar, log, logError } from "./config";
import type { IpFinding } from "./types";

// The Workers Free plan allows 50 external subrequests per invocation.
const FETCH_BUDGET = 45;
// At most one GraphQL query and one Access Rule DELETE per row.
const BATCH_LIMIT = FETCH_BUDGET - 1;
const MAX_QUERY_AGE_MS = 29 * 24 * 60 * 60 * 1000;

// Filtered to the one IP and grouped by status only, so the result cannot be
// truncated by other clients' traffic.
const RELEASE_VOLUME_QUERY = `
  query ReleaseVolume($zoneTag: string, $ip: string, $start: Time, $end: Time) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        httpRequestsAdaptiveGroups(
          limit: 2
          filter: {
            clientIP: $ip
            datetime_geq: $start
            datetime_lt: $end
            edgeResponseStatus_in: [404, 429]
          }
        ) {
          count
          dimensions { edgeResponseStatus }
          confidence(level: 0.95) { count { lower } }
        }
      }
    }
  }
`;

interface ReleaseVolumeData {
  viewer: {
    zones: Array<{
      httpRequestsAdaptiveGroups: Array<{ confidence: { count: { lower: number } } }>;
    }>;
  };
}

// 404/429 only, matching the baseline; 403s from the JS Challenge don't count.
async function queryPostVolume(
  env: Env,
  zoneId: string,
  ip: string,
  start: string,
  end: string,
): Promise<number> {
  const data = await cfGraphql<ReleaseVolumeData>(env, RELEASE_VOLUME_QUERY, { zoneTag: zoneId, ip, start, end });
  const zone = data.viewer.zones[0];
  // A missing zone is not evidence that the IP went quiet.
  if (!zone) throw new Error("zone not found in viewer response");
  return zone.httpRequestsAdaptiveGroups.reduce((sum, g) => sum + g.confidence.count.lower, 0);
}

interface ReleaseDecision {
  reason: "drop" | "quiet-window";
  current: number;
  baseline: number;
}

async function releaseOne(
  env: Env,
  row: IpFinding,
  nowIso: string,
  nowMs: number,
  countFetch: () => void,
): Promise<ReleaseDecision | null> {
  const dropRatio = numVar(env.RELEASE_DROP_RATIO, 0.9);
  const windowDays = numVar(env.RELEASE_WINDOW_DAYS, 7);

  if (row.challenged_at === null) {
    log("release_skip_no_challenge_time", { zone_id: row.zone_id, ip: row.ip });
    return null;
  }
  const challengedMs = Date.parse(row.challenged_at);
  if (Number.isNaN(challengedMs)) {
    logError("release_bad_challenged_at", new Error("unparseable challenged_at"), {
      zone_id: row.zone_id,
      ip: row.ip,
      challenged_at: row.challenged_at,
    });
    return null;
  }

  const baseline = row.baseline_failed ?? 0;
  const dropThreshold = baseline * (1 - dropRatio);
  const windowExpired = nowMs - challengedMs > windowDays * 24 * 60 * 60 * 1000;
  const releaseReason = (volume: number): "drop" | "quiet-window" | null => {
    if (volume <= dropThreshold) return "drop";
    return windowExpired && volume === 0 ? "quiet-window" : null;
  };

  const start = new Date(Math.max(challengedMs, nowMs - MAX_QUERY_AGE_MS)).toISOString();
  countFetch();
  const current = await queryPostVolume(env, row.zone_id, row.ip, start, nowIso);
  const reason = releaseReason(current);
  if (reason === null) {
    log("release_kept", {
      zone_id: row.zone_id,
      ip: row.ip,
      post_volume: current,
      baseline_failed: baseline,
      drop_threshold: dropThreshold,
    });
    return null;
  }

  if (row.rule_id !== null) {
    countFetch();
    await deleteAccessRule(env, row.zone_id, row.rule_id);
  }
  return { reason, current, baseline };
}

export async function runReleaseLoop(env: Env): Promise<void> {
  const nowIso = new Date().toISOString();
  const nowMs = Date.now();

  const { results } = await env.DB.prepare(
    // NULL (never checked) sorts first.
    "SELECT * FROM ip_findings WHERE status = 'challenged' ORDER BY release_checked_at, challenged_at, zone_id, ip LIMIT ?",
  )
    .bind(BATCH_LIMIT)
    .all<IpFinding>();
  log("release_loop_start", { batch: results.length });
  let processed = 0;
  let fetches = 0;
  for (const row of results) {
    if (fetches + 2 > FETCH_BUDGET) break;
    processed++;
    let decision: ReleaseDecision | null = null;
    try {
      decision = await releaseOne(env, row, nowIso, nowMs, () => { fetches++; });
    } catch (err) {
      // Leave this row unchecked so the next invocation retries it first.
      if (err instanceof SubrequestBudgetError) {
        logError("release_budget_exhausted", err, { zone_id: row.zone_id, ip: row.ip });
        processed--;
        break;
      }
      logError("release_row_failed", err, { zone_id: row.zone_id, ip: row.ip });
    }
    // Advance kept and failed rows too, so they cannot starve the rest.
    const set = decision ? "status = 'released', released_at = ?1, " : "";
    try {
      await env.DB.prepare(
        `UPDATE ip_findings SET ${set}release_checked_at = ?1 WHERE zone_id = ?2 AND ip = ?3`,
      )
        .bind(nowIso, row.zone_id, row.ip)
        .run();
      if (decision) {
        log("ip_released", {
          zone_id: row.zone_id,
          ip: row.ip,
          reason: decision.reason,
          post_volume: decision.current,
          baseline_failed: decision.baseline,
          rule_id: row.rule_id,
        });
      }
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

  log("release_loop_done", { batch: results.length, processed, fetches });
}
