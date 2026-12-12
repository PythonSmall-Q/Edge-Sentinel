// Pure per-IP feature-vector aggregation. No I/O, no Env — inputs are the
// already-fetched GraphQL/telemetry rows, output feeds the Workers AI judgement.

import type { ConfidentCount, FirewallGroup, IpFeatures, StatusGroup, TelemetryIpCount } from "./types";

export const PROBE_PATHS: readonly string[] = [
  "/wp-admin",
  "wp-login",
  "xmlrpc.php",
  ".env",
  ".git",
  ".svn",
  "phpmyadmin",
  "phpinfo",
  "/etc/passwd",
  "credentials",
  "secret",
  "/actuator",
  ".terraform",
  "composer.json",
  "openapi.json",
  "swagger",
  ".sql",
  "debug.log",
  "nginx.conf",
  "id_rsa",
  "/config",
  "/backup",
];

const SUSPICIOUS_UA = /sqlmap|nikto|nmap|masscan|hydra|python-requests|curl\/|wget|go-http-client/i;

interface IpAccumulator {
  lowerBoundCount: number;
  sampleSize: number;
  asn: number;
  userAgent: string | null;
  topFirewallLower: number; // `lower` of the firewall row that set asn/userAgent
  notFoundCount: number;
  rateLimitedCount: number;
  otherFailedCount: number;
  probeHits: number;
  probeSuccessCount: number;
  probeSamples: Map<string, number>; // path -> lowest observed status
  paths: Set<string>;
}

function emptyAccumulator(): IpAccumulator {
  return {
    lowerBoundCount: 0,
    sampleSize: 0,
    asn: 0,
    userAgent: null,
    topFirewallLower: -1,
    notFoundCount: 0,
    rateLimitedCount: 0,
    otherFailedCount: 0,
    probeHits: 0,
    probeSuccessCount: 0,
    probeSamples: new Map<string, number>(),
    paths: new Set<string>(),
  };
}

function isProbePath(path: string): boolean {
  const lower = path.toLowerCase();
  return PROBE_PATHS.some((probe) => lower.includes(probe));
}

export function buildFeatures(
  zoneId: string,
  firewall: FirewallGroup[],
  status: StatusGroup[],
  telemetry: TelemetryIpCount[],
  probes: StatusGroup[] = [],
  httpVolumes: Array<{ clientIP: string; count: ConfidentCount }> = [],
): IpFeatures[] {
  const byIp = new Map<string, IpAccumulator>();
  const get = (ip: string): IpAccumulator => {
    let acc = byIp.get(ip);
    if (acc === undefined) {
      acc = emptyAccumulator();
      byIp.set(ip, acc);
    }
    return acc;
  };

  for (const row of httpVolumes) {
    const acc = get(row.clientIP);
    acc.lowerBoundCount += row.count.lower;
    acc.sampleSize += row.count.sampleSize;
  }

  for (const row of firewall) {
    const acc = get(row.clientIP);
    if (httpVolumes.length === 0) {
      acc.lowerBoundCount += row.count.lower;
      acc.sampleSize += row.count.sampleSize;
    }
    if (row.count.lower > acc.topFirewallLower) {
      acc.topFirewallLower = row.count.lower;
      acc.asn = row.clientASN;
      acc.userAgent = row.userAgent;
    }
  }

  for (const row of status) {
    const acc = get(row.clientIP);
    if (row.edgeResponseStatus === 404) acc.notFoundCount += row.count.lower;
    else if (row.edgeResponseStatus === 429) acc.rateLimitedCount += row.count.lower;
    else if (row.edgeResponseStatus >= 400) acc.otherFailedCount += row.count.lower;
    acc.paths.add(row.clientRequestPath);
  }

  // All-status sensitive-path matches (includes 2xx SPA fallback responses).
  for (const row of probes) {
    const acc = get(row.clientIP);
    acc.paths.add(row.clientRequestPath);
    if (!isProbePath(row.clientRequestPath)) continue;
    acc.probeHits += row.count.lower;
    if (row.edgeResponseStatus < 400) acc.probeSuccessCount += row.count.lower;
    const prev = acc.probeSamples.get(row.clientRequestPath);
    if (prev === undefined || row.edgeResponseStatus < prev) {
      acc.probeSamples.set(row.clientRequestPath, row.edgeResponseStatus);
    }
  }

  for (const row of telemetry) {
    const acc = get(row.clientIP);
    if (row.status === 404) acc.notFoundCount += row.count;
    if (row.status === 429) acc.rateLimitedCount += row.count;
  }

  const features: IpFeatures[] = [];
  for (const [ip, acc] of byIp) {
    const failedTotal = acc.notFoundCount + acc.rateLimitedCount + acc.otherFailedCount;
    const failedRatio = Math.min(failedTotal / Math.max(acc.lowerBoundCount, 1), 1);
    const probeSamples = [...acc.probeSamples.entries()]
      .slice(0, 8)
      .map(([path, st]) => `${st} ${path}`);
    features.push({
      zoneId,
      ip,
      asn: acc.asn,
      lowerBoundCount: acc.lowerBoundCount,
      sampleSize: acc.sampleSize,
      notFoundCount: acc.notFoundCount,
      rateLimitedCount: acc.rateLimitedCount,
      otherFailedCount: acc.otherFailedCount,
      failedRatio,
      probeHits: acc.probeHits,
      probeSuccessCount: acc.probeSuccessCount,
      probeSamples,
      distinctPaths: acc.paths.size,
      userAgent: acc.userAgent,
      uaSuspicious:
        acc.userAgent === null || acc.userAgent === "" || SUSPICIOUS_UA.test(acc.userAgent),
    });
  }

  features.sort((a, b) => b.lowerBoundCount - a.lowerBoundCount);
  return features;
}
