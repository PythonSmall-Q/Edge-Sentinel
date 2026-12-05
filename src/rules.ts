import { cfApi, CfApiError } from "./cf";
import { log } from "./config";

interface AccessRuleResult {
  id: string;
}

// Create a zone-level IP Access Rule with mode js_challenge. Returns the rule id.
export async function createJsChallengeRule(
  env: Env,
  zoneId: string,
  ip: string,
  note: string,
): Promise<string> {
  const rule = await cfApi<AccessRuleResult>(env, `/zones/${zoneId}/firewall/access_rules/rules`, {
    method: "POST",
    body: JSON.stringify({
      mode: "js_challenge",
      configuration: { target: "ip", value: ip },
      notes: note,
    }),
  });
  log("access_rule_created", { zoneId, ip, ruleId: rule.id });
  return rule.id;
}

// Delete a zone-level IP Access Rule. A 404 is treated as already-deleted success.
export async function deleteAccessRule(
  env: Env,
  zoneId: string,
  ruleId: string,
): Promise<void> {
  try {
    await cfApi<unknown>(env, `/zones/${zoneId}/firewall/access_rules/rules/${ruleId}`, {
      method: "DELETE",
    });
    log("access_rule_deleted", { zoneId, ruleId });
  } catch (err) {
    if (err instanceof CfApiError && err.status === 404) {
      log("access_rule_already_gone", { zoneId, ruleId });
      return;
    }
    throw err;
  }
}
