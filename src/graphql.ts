import { cfGraphql } from "./cf";
import { log } from "./config";
import type { ConfidentCount, FirewallGroup, StatusGroup } from "./types";

const FIREWALL_GROUPS = `
        firewall: firewallEventsAdaptive(
          limit: 1000
          filter: { datetime_geq: $start, datetime_lt: $end }
          orderBy: [datetime_DESC]
        ) {
          clientIP
          clientAsn
          userAgent
        }
`;

const FAILED_GROUPS = `
        failed: httpRequestsAdaptiveGroups(
          limit: 1000
          filter: {
            datetime_geq: $start
            datetime_lt: $end
            edgeResponseStatus_geq: 400
          }
          orderBy: [count_DESC]
        ) {
          count
          dimensions {
            clientIP
            edgeResponseStatus
            clientRequestPath
          }
          confidence(level: 0.95) {
            count {
              estimate
              lower
              upper
              sampleSize
            }
          }
        }
`;

// Probe-path patterns (GraphQL LIKE wildcards). Queried across ALL status
// codes so scanners hitting an SPA/Pages 200 fallback page are still caught.
const PROBE_PATH_LIKE_PATTERNS = [
  "%wp-admin%",
  "%wp-login%",
  "%xmlrpc.php%",
  "%.env%",
  "%.git%",
  "%.svn%",
  "%phpmyadmin%",
  "%phpinfo%",
  "%/etc/passwd%",
  "%credentials%",
  "%secret%",
  "%/actuator%",
  "%.terraform%",
  "%composer.json%",
  "%openapi.json%",
  "%swagger%",
  "%.sql%",
  "%debug.log%",
  "%nginx.conf%",
  "%id_rsa%",
  "%/config%",
  "%/backup%",
] as const;

const PROBE_FILTER_OR = PROBE_PATH_LIKE_PATTERNS.map(
  (pattern) => `{ clientRequestPath_like: ${JSON.stringify(pattern)} }`,
).join(", ");

const PROBE_GROUPS = `
        probes: httpRequestsAdaptiveGroups(
          limit: 1000
          filter: {
            datetime_geq: $start
            datetime_lt: $end
            OR: [${PROBE_FILTER_OR}]
          }
          orderBy: [count_DESC]
        ) {
          count
          dimensions {
            clientIP
            edgeResponseStatus
            clientRequestPath
          }
          confidence(level: 0.95) {
            count {
              estimate
              lower
              upper
              sampleSize
            }
          }
        }
`;

const VOLUME_GROUPS = `
        volumes: httpRequestsAdaptiveGroups(
          limit: 1000
          filter: { datetime_geq: $start, datetime_lt: $end }
          orderBy: [count_DESC]
        ) {
          dimensions { clientIP }
          confidence(level: 0.95) {
            count { estimate lower upper sampleSize }
          }
        }
`;

function zoneQuery(name: string, groups: string): string {
  return `query ${name}($zoneTag: string, $start: Time, $end: Time) {
    viewer { zones(filter: { zoneTag: $zoneTag }) { ${groups} } }
  }`;
}

const ANALYSIS_QUERY = zoneQuery(
  "Analysis",
  `${FIREWALL_GROUPS} ${FAILED_GROUPS} ${PROBE_GROUPS} ${VOLUME_GROUPS}`,
);

interface GroupsData {
  viewer: {
    zones: Array<Record<string, unknown>>;
  };
}

interface RawGroup<TDimensions> {
  dimensions: TDimensions;
  confidence: {
    count: ConfidentCount;
  };
}

function unwrapGroups<TGroup, TDimensions>(
  data: GroupsData,
  zoneId: string,
  key: string,
  toFlat: (group: RawGroup<TDimensions>, count: ConfidentCount) => TGroup,
): TGroup[] {
  const zone = data?.viewer?.zones?.[0];
  if (!zone) {
    throw new Error(`GraphQL response missing zone ${zoneId}`);
  }
  const groups = zone[key];
  if (!Array.isArray(groups)) {
    throw new Error(`GraphQL response missing ${key} groups for zone ${zoneId}`);
  }
  return (groups as RawGroup<TDimensions>[]).map((group) =>
    toFlat(group, group.confidence.count),
  );
}

type FirewallEvent = { clientIP: string; clientAsn: number | string; userAgent: string | null };
type StatusDimensions = { clientIP: string; edgeResponseStatus: number; clientRequestPath: string };
type VolumeDimensions = { clientIP: string };

function firewallGroups(data: GroupsData, zoneId: string): FirewallGroup[] {
  const events = data?.viewer?.zones?.[0]?.firewall;
  if (!Array.isArray(events)) throw new Error(`GraphQL response missing firewall events for zone ${zoneId}`);
  const groups = new Map<string, FirewallGroup>();
  for (const event of events as FirewallEvent[]) {
    const asn = Number(event.clientAsn);
    if (!event.clientIP || !Number.isFinite(asn)) throw new Error(`Invalid firewall event for zone ${zoneId}`);
    const userAgent = event.userAgent ?? "";
    const key = JSON.stringify([event.clientIP, asn, userAgent]);
    let group = groups.get(key);
    if (!group) {
      group = {
        clientIP: event.clientIP,
        clientASN: asn,
        userAgent,
        count: { estimate: 0, lower: 0, upper: 0, sampleSize: 0 },
      };
      groups.set(key, group);
    }
    // Raw observed events are not extrapolated to unsampled traffic.
    group.count.estimate++;
    group.count.lower++;
    group.count.upper++;
    group.count.sampleSize++;
  }
  return [...groups.values()];
}

function flattenStatus(group: RawGroup<StatusDimensions>, count: ConfidentCount): StatusGroup {
  return { ...group.dimensions, count };
}

// Fetch all four datasets in one subrequest using GraphQL aliases.
export async function queryAnalysis(
  env: Env,
  zoneId: string,
  start: string,
  end: string,
): Promise<[FirewallGroup[], StatusGroup[], StatusGroup[], Array<{ clientIP: string; count: ConfidentCount }>]> {
  const data = await cfGraphql<GroupsData>(env, ANALYSIS_QUERY, { zoneTag: zoneId, start, end });
  const firewall = firewallGroups(data, zoneId);
  const failed = unwrapGroups(data, zoneId, "failed", flattenStatus);
  const probes = unwrapGroups(data, zoneId, "probes", flattenStatus);
  const volumes = unwrapGroups(data, zoneId, "volumes", (group: RawGroup<VolumeDimensions>, count) => ({
    clientIP: group.dimensions.clientIP,
    count,
  }));
  log("graphql.analysis", {
    zoneId, start, end, firewall: firewall.length, failed: failed.length,
    probes: probes.length, volumes: volumes.length,
  });
  return [firewall, failed, probes, volumes];
}
