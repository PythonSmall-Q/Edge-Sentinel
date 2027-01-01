import { listZones } from "./zones";
import { queryAnalysis } from "./graphql";
import { SubrequestBudgetError } from "./cf";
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
  IpFeatures,
  ConfidentCount,
} from "./types";

const WINDOW_MINUTES = 15;
const MAX_JUDGEMENTS_PER_RUN = 100;
const MAX_ASN_LOOKUPS_PER_RUN = 200;

class AnalysisLimitError extends Error {}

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

  const zones = (await listZones(env)).sort((a, b) => a.id.localeCompare(b.id));
  // Rotate the starting zone so a busy account does not always defer the same zones.
  const offset = zones.length ? Math.floor(end.getTime() / (WINDOW_MINUTES * 60_000)) % zones.length : 0;
  const orderedZones = zones.slice(offset).concat(zones.slice(0, offset));
  log("analysis.start", { zones: zones.length, start: startIso, end: endIso });

  const minSampleSize = numVar(env.MIN_SAMPLE_SIZE, 30);
  const scoreThreshold = numVar(env.SCORE_THRESHOLD, 70);
  const asnTypes = new Map<number, string>();
  const budget = { judgements: 0, asnLookups: 0 };

  for (const zone of orderedZones) {
    try {
      let data: Awaited<ReturnType<typeof queryAnalysis>>;
      try {
        data = await queryAnalysis(env, zone.id, startIso, endIso);
      } catch (err) {
        if (err instanceof SubrequestBudgetError) throw err;
        logError("analysis.zone_query_failed", err, {
          zoneId: zone.id,
          zoneName: zone.name,
        });
        continue;
      }
      const [firewall, status, probes, httpVolumes] = data;
      const summary = await analyzeZone(env, zone, {
        firewall,
        status,
        probes,
        httpVolumes,
        minSampleSize,
        scoreThreshold,
        asnTypes,
        budget,
      });
      log("analysis.zone_summary", { ...summary });
      if (budget.judgements >= MAX_JUDGEMENTS_PER_RUN) {
        log("analysis.judgement_limit_reached", { limit: MAX_JUDGEMENTS_PER_RUN });
        break;
      }
    } catch (err) {
      if (err instanceof SubrequestBudgetError) {
        log("analysis.subrequest_budget_exhausted", { zoneId: zone.id });
        break;
      }
      if (err instanceof AnalysisLimitError) {
        log("analysis.asn_lookup_limit_reached", { zoneId: zone.id, limit: MAX_ASN_LOOKUPS_PER_RUN });
        break;
      }
      logError("analysis.zone_failed", err, { zoneId: zone.id, zoneName: zone.name });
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
    minSampleSize: number;
    scoreThreshold: number;
    asnTypes: Map<number, string>;
    budget: { judgements: number; asnLookups: number };
  },
): Promise<ZoneSummary> {
  const { firewall, status, probes, httpVolumes, minSampleSize, scoreThreshold, asnTypes, budget } = input;
  const features = buildFeatures(zone.id, firewall, status, probes, httpVolumes);
  const firewallByIp = new Map<string, FirewallGroup[]>();
  for (const row of firewall) {
    const rows = firewallByIp.get(row.clientIP) ?? [];
    rows.push(row);
    firewallByIp.set(row.clientIP, rows);
  }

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
    if (budget.judgements >= MAX_JUDGEMENTS_PER_RUN) break;

    const rows = firewallByIp.get(feature.ip) ?? [];
    if (rows.some((row) => isSearchEngineBot(row.userAgent))) continue;
    let excluded = false;
    for (const asn of new Set(rows.map((row) => row.clientASN))) {
      let asnType = asnTypes.get(asn);
      if (asnType === undefined) {
        if (budget.asnLookups >= MAX_ASN_LOOKUPS_PER_RUN) throw new AnalysisLimitError();
        budget.asnLookups++;
        asnType = await getAsnType(env, asn);
        asnTypes.set(asn, asnType);
      }
      if (asnType === "ACCESS_ISP") {
        excluded = true;
        break;
      }
    }
    if (excluded) continue;
    budget.judgements++;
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
     SET status = 'challenged', rule_id = ?, challenged_at = ?, baseline_failed = ?, release_checked_at = NULL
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
