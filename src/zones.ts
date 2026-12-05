import { cfApiList } from "./cf";
import { log } from "./config";
import type { Zone } from "./types";

interface ZoneApiResult {
  id: string;
  name: string;
}

// List every zone in the account, following /zones pagination via resultInfo.total_pages.
export async function listZones(env: Env): Promise<Zone[]> {
  const zones: Zone[] = [];
  let page = 1;
  let totalPages = 1;

  do {
    const { result, resultInfo } = await cfApiList<ZoneApiResult[]>(
      env,
      `/zones?per_page=50&page=${page}`,
    );
    totalPages = resultInfo?.total_pages ?? page;
    for (const z of result ?? []) {
      zones.push({ id: z.id, name: z.name });
    }
    page += 1;
  } while (page <= totalPages);

  log("zones_listed", { count: zones.length, pages: totalPages });
  return zones;
}
