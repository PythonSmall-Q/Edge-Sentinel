import { runAnalysisLoop } from "./analyze";
import { runReleaseLoop } from "./release";
import { log, logError } from "./config";
import { withSubrequestBudget } from "./cf";

const RELEASE_CRON = "23 3 * * *";

export default {
  async scheduled(event, env, ctx): Promise<void> {
    const isRelease = event.cron === RELEASE_CRON;
    const loop = isRelease ? "release" : "analysis";
    log("scheduled_start", { cron: event.cron, loop });
    const scopedEnv = withSubrequestBudget(env);
    const work = (isRelease ? runReleaseLoop(scopedEnv) : runAnalysisLoop(scopedEnv)).catch(
      (err: unknown) => {
        logError("scheduled_failed", err, { cron: event.cron, loop });
      },
    );
    ctx.waitUntil(work);
  },

  async fetch(): Promise<Response> {
    return Response.json({ ok: true, service: "edge-sentinel" });
  },
} satisfies ExportedHandler<Env>;
