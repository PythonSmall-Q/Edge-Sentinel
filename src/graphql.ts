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
            clientASN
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
            edgeResponseStatus_in: [404, 429]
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

// firewallEventsAdaptiveGroups over [start, end), grouped by clientIP/clientASN/userAgent.
// Judgements must use count.lower (95% confidence lower bound), never estimate.
export async function queryFirewallEvents(
  env: Env,
  zoneId: string,
  start: string,
  end: string,
): Promise<FirewallGroup[]> {
  const data = await cfGraphql<
    GroupsData<RawGroup<{ clientIP: string; clientASN: number; userAgent: string }>>
  >(env, FIREWALL_EVENTS_QUERY, { zoneTag: zoneId, start, end });
  const groups = unwrapGroups<
    FirewallGroup,
    { clientIP: string; clientASN: number; userAgent: string }
  >(data, zoneId, "graphql.firewall_events", (group, count) => ({
    clientIP: group.dimensions.clientIP,
    clientASN: group.dimensions.clientASN,
    userAgent: group.dimensions.userAgent,
    count,
  }));
  log("graphql.firewall_events", { zoneId, start, end, groups: groups.length });
  return groups;
}

// httpRequestsAdaptiveGroups over [start, end) filtered to edgeResponseStatus IN (404, 429),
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
