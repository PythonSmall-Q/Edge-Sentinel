import { listZones } from "./zones";
import { queryFirewallEvents, queryFailedRequests } from "./graphql";
import { queryFailedTelemetry } from "./observability";
import { getAsnType } from "./radar";
import { isSearchEngineBot } from "./bots";
import { buildFeatures } from "./aggregate";
import { judgeIp } from "./ai";
import { createJsChallengeRule } from "./rules";
import { numVar, log, logError } from "./config";
import type { Zone, FirewallGroup, StatusGroup, TelemetryIpCount, IpFeatures } from "./types";

const WINDOW_MINUTES = 15;
const ZONE_BATCH_SIZE = 4;

interface ZoneSummary {
  zoneId: string;
  zoneName: string;
  ipsAnalyzed: number;
  judgedMalicious: number;
  newlyChallenged: number;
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
        const [firewall, status] = result.value;
        const summary = await analyzeZone(
          env,
          zone,
          firewall,
          status,
          telemetry,
          minSampleSize,
          scoreThreshold,
        );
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
  firewall: FirewallGroup[],
  status: StatusGroup[],
  telemetry: TelemetryIpCount[],
  minSampleSize: number,
  scoreThreshold: number,
): Promise<ZoneSummary> {
  // Resolve each distinct ASN once, then drop rows from ACCESS_ISPs
  // (consumer ISPs: noisy, low signal) and search-engine bots.
  const asnTypes = new Map<number, string>();
  await Promise.all(
    [...new Set(firewall.map((row) => row.clientASN))].map(async (asn) => {
      asnTypes.set(asn, await getAsnType(env, asn));
    }),
  );

  const filteredFirewall = firewall.filter(
    (row) => asnTypes.get(row.clientASN) !== "ACCESS_ISP" && !isSearchEngineBot(row.userAgent),
  );

  const features = buildFeatures(zone.id, filteredFirewall, status, telemetry);

  let judgedMalicious = 0;
  let newlyChallenged = 0;

  for (const feature of features) {
    if (feature.sampleSize < minSampleSize) continue;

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
    ipsAnalyzed: features.length,
    judgedMalicious,
    newlyChallenged,
  };
}

// Upsert a malicious verdict: increment malicious_hits (insert with 1), refresh
// last_score/last_reason/last_seen_at, and challenge the IP once the hit count
// reaches the threshold. Returns true when a new JS Challenge rule was created.
async function recordMaliciousHit(
  env: Env,
  zoneId: string,
  feature: IpFeatures,
  score: number,
  reason: string,
): Promise<boolean> {
  const nowIso = new Date().toISOString();

  const existing = await env.DB.prepare(
    "SELECT * FROM ip_findings WHERE zone_id = ? AND ip = ?",
  )
    .bind(zoneId, feature.ip)
    .first<{ malicious_hits: number; status: string }>();

  const hits = (existing?.malicious_hits ?? 0) + 1;

  if (existing) {
    await env.DB.prepare(
      `UPDATE ip_findings
       SET malicious_hits = ?, last_score = ?, last_reason = ?, last_seen_at = ?
       WHERE zone_id = ? AND ip = ?`,
    )
      .bind(hits, score, reason, nowIso, zoneId, feature.ip)
      .run();
  } else {
    await env.DB.prepare(
      `INSERT INTO ip_findings
         (zone_id, ip, malicious_hits, status, last_score, last_reason, last_seen_at)
       VALUES (?, ?, 1, 'watching', ?, ?, ?)`,
    )
      .bind(zoneId, feature.ip, score, reason, nowIso)
      .run();
  }

  const threshold = numVar(env.MALICIOUS_HITS_THRESHOLD, 3);
  if (hits < threshold || existing?.status === "challenged") return false;

  const note = `edge-sentinel: score=${score} hits=${hits}`;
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
    score,
    hits,
    ruleId,
    baselineFailed,
  });
  return true;
}

// Non-malicious verdicts still refresh recency and the latest verdict, but
// never touch malicious_hits.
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
       last_score = excluded.last_score,
       last_reason = excluded.last_reason,
       last_seen_at = excluded.last_seen_at`,
  )
    .bind(zoneId, feature.ip, score, reason, nowIso)
    .run();
}
