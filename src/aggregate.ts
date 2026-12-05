// Pure per-IP feature-vector aggregation. No I/O, no Env — inputs are the
// already-fetched GraphQL/telemetry rows, output feeds the Workers AI judgement.

import type { FirewallGroup, IpFeatures, StatusGroup, TelemetryIpCount } from "./types";

export const PROBE_PATHS: readonly string[] = [
  "/wp-admin",
  "/.env",
  "/phpmyadmin",
  "/etc/passwd",
  "/xmlrpc.php",
  "/.git",
  "/wp-login",
  "/admin",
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
  probeHits: number;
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
    probeHits: 0,
    paths: new Set<string>(),
  };
}

export function buildFeatures(
  zoneId: string,
  firewall: FirewallGroup[],
  status: StatusGroup[],
  telemetry: TelemetryIpCount[],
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

  for (const row of firewall) {
    const acc = get(row.clientIP);
    acc.lowerBoundCount += row.count.lower;
    acc.sampleSize += row.count.sampleSize;
    if (row.count.lower > acc.topFirewallLower) {
      acc.topFirewallLower = row.count.lower;
      acc.asn = row.clientASN;
      acc.userAgent = row.userAgent;
    }
  }

  for (const row of status) {
    const acc = get(row.clientIP);
    if (row.edgeResponseStatus === 404) acc.notFoundCount += row.count.lower;
    if (row.edgeResponseStatus === 429) acc.rateLimitedCount += row.count.lower;
    acc.paths.add(row.clientRequestPath);
    const lowerPath = row.clientRequestPath.toLowerCase();
    if (PROBE_PATHS.some((probe) => lowerPath.includes(probe))) acc.probeHits += 1;
  }

  for (const row of telemetry) {
    const acc = get(row.clientIP);
    if (row.status === 404) acc.notFoundCount += row.count;
    if (row.status === 429) acc.rateLimitedCount += row.count;
  }

  const features: IpFeatures[] = [];
  for (const [ip, acc] of byIp) {
    const failedTotal = acc.notFoundCount + acc.rateLimitedCount;
    const failedRatio = Math.min(failedTotal / Math.max(acc.lowerBoundCount, 1), 1);
    features.push({
      zoneId,
      ip,
      asn: acc.asn,
      lowerBoundCount: acc.lowerBoundCount,
      sampleSize: acc.sampleSize,
      notFoundCount: acc.notFoundCount,
      rateLimitedCount: acc.rateLimitedCount,
      failedRatio,
      probeHits: acc.probeHits,
      distinctPaths: acc.paths.size,
      userAgent: acc.userAgent,
      uaSuspicious:
        acc.userAgent === null || acc.userAgent === "" || SUSPICIOUS_UA.test(acc.userAgent),
    });
  }

  features.sort((a, b) => b.lowerBoundCount - a.lowerBoundCount);
  return features;
}
