import { listZones } from "./zones";
import {
  queryFirewallEvents,
  queryFailedRequests,
  queryProbeRequests,
  queryHttpVolumes,
} from "./graphql";
import { queryFailedTelemetry } from "./observability";
import { getAsnType } from "./radar";
import { isSearchEngineBot } from "./bots";
import { buildFeatures } from "./aggregate";
import { judgeIp } from "./ai";
import { createJsChallengeRule } from "./rules";
import { numVar, log, logError } from "./config";
import type {
  Zone,
  FirewallGroup,
  StatusGroup,
  TelemetryIpCount,
  IpFeatures,
  ConfidentCount,
} from "./types";

const WINDOW_MINUTES = 15;
const ZONE_BATCH_SIZE = 4;

interface ZoneSummary {
  zoneId: string;
  zoneName: string;
  ipsInWindow: number;
  ipsJudged: number;
  judgedMalicious: number;
  newlyChallenged: number;
}

interface FindingState {
  malicious_hits: number;
  first_hit_at: string | null;
  status: string;
}

export async function runAnalysisLoop(env: Env): Promise<void> {
  const end = new Date();
  const start = new Date(end.getTime() - WINDOW_MINUTES * 60_000);
  const startIso = start.toISOString();
  const endIso = end.toISOString();

  const zones = await listZones(env);
  log("analysis.start", { zones: zones.length, start: startIso, end: endIso });

  const telemetry = await queryFailedTelemetry(env, startIso, endIso);
  const minSampleSize = numVar(env.MIN_SAMPLE_SIZE, 30);
  const scoreThreshold = numVar(env.SCORE_THRESHOLD, 70);

  for (let i = 0; i < zones.length; i += ZONE_BATCH_SIZE) {
    const batch = zones.slice(i, i + ZONE_BATCH_SIZE);
    const results = await Promise.allSettled(
      batch.map((zone) =>
        Promise.all([
          queryFirewallEvents(env, zone.id, startIso, endIso),
          queryFailedRequests(env, zone.id, startIso, endIso),
          queryProbeRequests(env, zone.id, startIso, endIso),
          queryHttpVolumes(env, zone.id, startIso, endIso),
        ]),
      ),
    );

    for (let j = 0; j < batch.length; j++) {
      const zone = batch[j];
      const result = results[j];
      if (result.status === "rejected") {
        logError("analysis.zone_query_failed", result.reason, {
          zoneId: zone.id,
          zoneName: zone.name,
        });
        continue;
      }
      try {
        const [firewall, status, probes, httpVolumes] = result.value;
        const summary = await analyzeZone(env, zone, {
          firewall,
          status,
          probes,
          httpVolumes,
          telemetry,
          minSampleSize,
          scoreThreshold,
        });
        log("analysis.zone_summary", { ...summary });
      } catch (err) {
        logError("analysis.zone_failed", err, { zoneId: zone.id, zoneName: zone.name });
      }
    }
  }
}

async function analyzeZone(
  env: Env,
  zone: Zone,
  input: {
    firewall: FirewallGroup[];
    status: StatusGroup[];
    probes: StatusGroup[];
    httpVolumes: Array<{ clientIP: string; count: ConfidentCount }>;
    telemetry: TelemetryIpCount[];
    minSampleSize: number;
    scoreThreshold: number;
  },
): Promise<ZoneSummary> {
  const { firewall, status, probes, httpVolumes, telemetry, minSampleSize, scoreThreshold } = input;

  // Resolve each distinct ASN once, then exclude consumer ISPs and search bots
  // across every data source (including all-status probe rows).
  const asnTypes = new Map<number, string>();
  await Promise.all(
    [...new Set(firewall.map((row) => row.clientASN))].map(async (asn) => {
      asnTypes.set(asn, await getAsnType(env, asn));
    }),
  );
  const excludedIps = new Set(
    firewall
      .filter(
        (row) => asnTypes.get(row.clientASN) === "ACCESS_ISP" || isSearchEngineBot(row.userAgent),
      )
      .map((row) => row.clientIP),
  );

  const features = buildFeatures(
    zone.id,
    firewall,
    status.filter((r) => !excludedIps.has(r.clientIP)),
    telemetry,
    probes.filter((r) => !excludedIps.has(r.clientIP)),
    httpVolumes.filter((r) => !excludedIps.has(r.clientIP)),
  );

  let ipsJudged = 0;
  let judgedMalicious = 0;
  let newlyChallenged = 0;

  for (const feature of features) {
    const enoughVolume =
      feature.sampleSize >= minSampleSize ||
      (feature.sampleSize >= 10 && feature.probeHits >= 3);
    if (!enoughVolume) continue;

    // Deterministic cost guard: skip AI for IPs with zero probe hits and mostly
    // non-error traffic.
    if (feature.probeHits === 0 && feature.failedRatio < 0.5) continue;

    ipsJudged++;
    const verdict = await judgeIp(env, feature);
    if (verdict.malicious && verdict.score >= scoreThreshold) {
      judgedMalicious++;
      if (await recordMaliciousHit(env, zone.id, feature, verdict.score, verdict.reason)) {
        newlyChallenged++;
      }
    } else {
      await recordBenignVerdict(env, zone.id, feature, verdict.score, verdict.reason);
    }
  }

  return {
    zoneId: zone.id,
    zoneName: zone.name,
    ipsInWindow: features.length,
    ipsJudged,
    judgedMalicious,
    newlyChallenged,
  };
}

// Record a malicious hit inside a rolling HIT_WINDOW_HOURS window. Sub-threshold
// IPs stay in `watching` so the next cron run continues accumulating them.
// High-confidence scanners (score >= INSTANT_SCORE_THRESHOLD with repeated
// probe hits) are challenged immediately without waiting for 3 hits.
async function recordMaliciousHit(
  env: Env,
  zoneId: string,
  feature: IpFeatures,
  score: number,
  reason: string,
): Promise<boolean> {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const windowMs = numVar(env.HIT_WINDOW_HOURS, 24) * 60 * 60 * 1000;

  const existing = await env.DB.prepare(
    "SELECT malicious_hits, first_hit_at, status FROM ip_findings WHERE zone_id = ? AND ip = ?",
  )
    .bind(zoneId, feature.ip)
    .first<FindingState>();

  if (existing?.status === "challenged") return false;

  const withinWindow =
    existing?.first_hit_at != null &&
    Number.isFinite(Date.parse(existing.first_hit_at)) &&
    nowMs - Date.parse(existing.first_hit_at) <= windowMs;

  const hits = withinWindow ? existing.malicious_hits + 1 : 1;
  const firstHitAt = withinWindow ? existing.first_hit_at : nowIso;

  await env.DB.prepare(
    `INSERT INTO ip_findings
       (zone_id, ip, malicious_hits, first_hit_at, status, last_score, last_reason, last_seen_at)
     VALUES (?, ?, ?, ?, 'watching', ?, ?, ?)
     ON CONFLICT (zone_id, ip) DO UPDATE SET
       malicious_hits = excluded.malicious_hits,
       first_hit_at = excluded.first_hit_at,
       last_score = excluded.last_score,
       last_reason = excluded.last_reason,
       last_seen_at = excluded.last_seen_at`,
  )
    .bind(zoneId, feature.ip, hits, firstHitAt, score, reason, nowIso)
    .run();

  const instantScore = numVar(env.INSTANT_SCORE_THRESHOLD, 90);
  const instantProbes = numVar(env.INSTANT_PROBE_HITS, 5);
  const instantThreat = score >= instantScore && feature.probeHits >= instantProbes;
  const accumulatedThreat = hits >= numVar(env.MALICIOUS_HITS_THRESHOLD, 3);
  if (!instantThreat && !accumulatedThreat) return false;

  const trigger = instantThreat && hits < numVar(env.MALICIOUS_HITS_THRESHOLD, 3) ? "instant" : "accumulated";
  const note = `edge-sentinel: score=${score} hits=${hits} probes=${feature.probeHits} (${trigger})`;
  const ruleId = await createJsChallengeRule(env, zoneId, feature.ip, note);
  const baselineFailed = feature.notFoundCount + feature.rateLimitedCount;

  await env.DB.prepare(
    `UPDATE ip_findings
     SET status = 'challenged', rule_id = ?, challenged_at = ?, baseline_failed = ?
     WHERE zone_id = ? AND ip = ?`,
  )
    .bind(ruleId, nowIso, baselineFailed, zoneId, feature.ip)
    .run();

  log("analysis.ip_challenged", {
    zoneId,
    ip: feature.ip,
    trigger,
    score,
    hits,
    probeHits: feature.probeHits,
    ruleId,
    baselineFailed,
  });
  return true;
}

// Sub-threshold / benign verdicts stay in D1 for cross-run accumulation, but
// decay one stale hit (floor 0) so isolated incidents don't stack forever.
async function recordBenignVerdict(
  env: Env,
  zoneId: string,
  feature: IpFeatures,
  score: number,
  reason: string,
): Promise<void> {
  const nowIso = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO ip_findings
       (zone_id, ip, malicious_hits, status, last_score, last_reason, last_seen_at)
     VALUES (?, ?, 0, 'watching', ?, ?, ?)
     ON CONFLICT (zone_id, ip) DO UPDATE SET
       malicious_hits = CASE
         WHEN ip_findings.status = 'challenged' THEN ip_findings.malicious_hits
         ELSE MAX(0, ip_findings.malicious_hits - 1)
       END,
       last_score = excluded.last_score,
       last_reason = excluded.last_reason,
       last_seen_at = excluded.last_seen_at`,
  )
    .bind(zoneId, feature.ip, score, reason, nowIso)
    .run();
}
