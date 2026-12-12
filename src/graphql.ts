import { cfGraphql } from "./cf";
import { log } from "./config";
import type { ConfidentCount, FirewallGroup, StatusGroup } from "./types";

const FIREWALL_EVENTS_QUERY = `
  query FirewallEvents($zoneTag: string, $start: Time, $end: Time) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        firewallEventsAdaptiveGroups(
          limit: 1000
          filter: { datetime_geq: $start, datetime_lt: $end }
          orderBy: [count_DESC]
        ) {
          count
          dimensions {
            clientIP
            clientAsn
            userAgent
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
      }
    }
  }
`;

const FAILED_REQUESTS_QUERY = `
  query FailedRequests($zoneTag: string, $start: Time, $end: Time) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        httpRequestsAdaptiveGroups(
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

const PROBE_REQUESTS_QUERY = `
  query ProbeRequests($zoneTag: string, $start: Time, $end: Time) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        httpRequestsAdaptiveGroups(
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
      }
    }
  }
`;

interface GroupsData<TGroup> {
  viewer: {
    zones: Array<{
      groups: TGroup[];
    }>;
  };
}

interface RawGroup<TDimensions> {
  count: number;
  dimensions: TDimensions;
  confidence: {
    count: ConfidentCount;
  };
}

function unwrapGroups<TGroup, TDimensions>(
  data: GroupsData<RawGroup<TDimensions>>,
  zoneId: string,
  event: string,
  toFlat: (group: RawGroup<TDimensions>, count: ConfidentCount) => TGroup,
): TGroup[] {
  const zone = data.viewer.zones[0];
  if (!zone) {
    log(event, { zoneId, groups: 0, note: "zone not found in viewer response" });
    return [];
  }
  return zone.groups.map((group) => toFlat(group, group.confidence.count));
}

// firewallEventsAdaptiveGroups over [start, end), grouped by clientIP/clientAsn/userAgent.
// Judgements must use count.lower (95% confidence lower bound), never estimate.
export async function queryFirewallEvents(
  env: Env,
  zoneId: string,
  start: string,
  end: string,
): Promise<FirewallGroup[]> {
  const data = await cfGraphql<
    GroupsData<RawGroup<{ clientIP: string; clientAsn: number; userAgent: string }>>
  >(env, FIREWALL_EVENTS_QUERY, { zoneTag: zoneId, start, end });
  const groups = unwrapGroups<
    FirewallGroup,
    { clientIP: string; clientAsn: number; userAgent: string }
  >(data, zoneId, "graphql.firewall_events", (group, count) => ({
    clientIP: group.dimensions.clientIP,
    clientASN: group.dimensions.clientAsn,
    userAgent: group.dimensions.userAgent,
    count,
  }));
  log("graphql.firewall_events", { zoneId, start, end, groups: groups.length });
  return groups;
}

// httpRequestsAdaptiveGroups over [start, end) filtered to edgeResponseStatus >= 400,
// grouped by clientIP/edgeResponseStatus/clientRequestPath.
export async function queryFailedRequests(
  env: Env,
  zoneId: string,
  start: string,
  end: string,
): Promise<StatusGroup[]> {
  const data = await cfGraphql<
    GroupsData<RawGroup<{ clientIP: string; edgeResponseStatus: number; clientRequestPath: string }>>
  >(env, FAILED_REQUESTS_QUERY, { zoneTag: zoneId, start, end });
  const groups = unwrapGroups<
    StatusGroup,
    { clientIP: string; edgeResponseStatus: number; clientRequestPath: string }
  >(data, zoneId, "graphql.failed_requests", (group, count) => ({
    clientIP: group.dimensions.clientIP,
    edgeResponseStatus: group.dimensions.edgeResponseStatus,
    clientRequestPath: group.dimensions.clientRequestPath,
    count,
  }));
  log("graphql.failed_requests", { zoneId, start, end, groups: groups.length });
  return groups;
}

// Total HTTP request volume per clientIP (all statuses, one row per IP).
// Unlike firewallEventsAdaptiveGroups this also covers IPs that never
// triggered a WAF rule, so sampleSize reflects real request volume.
export async function queryHttpVolumes(
  env: Env,
  zoneId: string,
  start: string,
  end: string,
): Promise<Array<{ clientIP: string; count: ConfidentCount }>> {
  const data = await cfGraphql<
    GroupsData<RawGroup<Record<string, never>>>
  >(
    env,
    `
      query HttpVolumes($zoneTag: string, $start: Time, $end: Time) {
        viewer {
          zones(filter: { zoneTag: $zoneTag }) {
            httpRequestsAdaptiveGroups(
              limit: 1000
              filter: { datetime_geq: $start, datetime_lt: $end }
              orderBy: [count_DESC]
            ) {
              dimensions {
                clientIP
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
          }
        }
      }
    `,
    { zoneTag: zoneId, start, end },
  );
  const zone = data.viewer.zones[0];
  return (zone?.groups ?? []).map((g) => ({
    clientIP: g.dimensions.clientIP,
    count: g.confidence.count,
  }));
}

// httpRequestsAdaptiveGroups across ALL status codes for paths matching
// sensitive-file/config probes (catches SPA/Pages 200 fallback probes).
export async function queryProbeRequests(
  env: Env,
  zoneId: string,
  start: string,
  end: string,
): Promise<StatusGroup[]> {
  const data = await cfGraphql<
    GroupsData<RawGroup<{ clientIP: string; edgeResponseStatus: number; clientRequestPath: string }>>
  >(env, PROBE_REQUESTS_QUERY, { zoneTag: zoneId, start, end });
  const groups = unwrapGroups<
    StatusGroup,
    { clientIP: string; edgeResponseStatus: number; clientRequestPath: string }
  >(data, zoneId, "graphql.probe_requests", (group, count) => ({
    clientIP: group.dimensions.clientIP,
    edgeResponseStatus: group.dimensions.edgeResponseStatus,
    clientRequestPath: group.dimensions.clientRequestPath,
    count,
  }));
  log("graphql.probe_requests", { zoneId, start, end, groups: groups.length });
  return groups;
}
