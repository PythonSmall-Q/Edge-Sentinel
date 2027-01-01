import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { afterEach, test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { withSubrequestBudget } from "../src/cf.ts";
import { runReleaseLoop } from "../src/release.ts";

const original = { fetch: globalThis.fetch, log: console.log, error: console.error };
afterEach(() => {
  globalThis.fetch = original.fetch;
  console.log = original.log;
  console.error = original.error;
});

function database(count) {
  const db = new DatabaseSync(":memory:");
  const dir = new URL("../migrations/", import.meta.url);
  for (const file of readdirSync(dir).sort()) db.exec(readFileSync(new URL(file, dir), "utf8"));
  const insert = db.prepare(
    `INSERT INTO ip_findings (zone_id, ip, status, rule_id, challenged_at, baseline_failed)
     VALUES ('z', ?, 'challenged', ?, ?, 100)`,
  );
  // Distinct timestamps, as in production: no telemetry sharing between rows.
  for (let i = 0; i < count; i++) insert.run(`ip${i}`, `rule${i}`, new Date(Date.now() - 3_600_000 + i).toISOString());
  return db;
}

// volume: 404/429 lower bound GraphQL reports for every IP.
async function run(db, volume) {
  const calls = { total: 0, graphql: [], variables: [], deletes: 0, queries: 0 };
  console.log = console.error = () => {};
  globalThis.fetch = async (url, init) => {
    calls.total++;
    if (url.endsWith("/graphql")) {
      const variables = JSON.parse(init.body).variables;
      calls.graphql.push(variables.ip);
      calls.variables.push(variables);
      const groups = volume ? [{ confidence: { count: { lower: volume } } }] : [];
      return Response.json({ data: { viewer: { zones: [{ httpRequestsAdaptiveGroups: groups }] } } });
    }
    if (init.method === "DELETE") calls.deletes++;
    const result = url.endsWith("/keys")
      ? [
          { key: "$workers.event.response.status", type: "number" },
          { key: "clientIP", type: "string" },
        ]
      : { calculations: [] };
    return Response.json({ success: true, result });
  };
  const DB = {
    prepare(sql) {
      let args = [];
      const statement = {
        bind: (...values) => ((args = values), statement),
        all: async () => (calls.queries++, { results: db.prepare(sql).all(...args) }),
        run: async () => (calls.queries++, db.prepare(sql).run(...args)),
      };
      return statement;
    },
  };
  await runReleaseLoop(withSubrequestBudget({ DB, ACCOUNT_ID: "a", CF_API_TOKEN: "t" }));
  return calls;
}

const released = (db) =>
  db.prepare("SELECT count(*) AS n FROM ip_findings WHERE status = 'released'").get().n;

test("kept rows cost one request and rotate across invocations", async () => {
  const db = database(100);
  const seen = new Set();
  for (let i = 0; i < 5; i++) {
    const calls = await run(db, 50);
    assert.equal(calls.total, calls.graphql.length);
    assert.ok(calls.total <= 45 && calls.queries <= 50);
    calls.graphql.forEach((ip) => seen.add(ip));
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
  assert.equal(seen.size, 100);
  assert.equal(released(db), 0);
});

test("releases stay within the request budget and eventually finish", async () => {
  const db = database(30);
  const first = await run(db, 0);
  assert.ok(first.total <= 45);
  assert.equal(released(db), first.deletes);
  assert.equal(first.deletes, 22);
  await run(db, 0);
  await run(db, 0);
  assert.equal(released(db), 30);
});

test("budget exhaustion stops the loop without advancing the row", async () => {
  const db = database(3);
  console.log = console.error = () => {};
  const env = withSubrequestBudget({ ACCOUNT_ID: "a", CF_API_TOKEN: "t" });
  globalThis.fetch = async () => Response.json({ success: true, data: {}, result: null });
  const { cfApi } = await import("../src/cf.ts");
  for (let i = 0; i < 45; i++) await cfApi(env, "/spend");
  env.DB = {
    prepare(sql) {
      let args = [];
      const statement = {
        bind: (...values) => ((args = values), statement),
        all: async () => ({ results: db.prepare(sql).all(...args) }),
        run: async () => db.prepare(sql).run(...args),
      };
      return statement;
    },
  };
  await runReleaseLoop(env);
  const checked = db.prepare("SELECT count(release_checked_at) AS n FROM ip_findings").get().n;
  assert.equal(checked, 0);
});

test("old challenges query within the free-plan retention window", async () => {
  const db = database(1);
  db.prepare("UPDATE ip_findings SET challenged_at = ?").run(new Date(Date.now() - 90 * 86400_000).toISOString());
  const calls = await run(db, 50);
  assert.equal(calls.total, 1);
  assert.equal(Date.parse(calls.variables[0].end) - Date.parse(calls.variables[0].start), 29 * 86400_000);
  assert.equal(released(db), 0);
});

test("missing GraphQL groups do not release a rule", async () => {
  const db = database(1);
  console.log = console.error = () => {};
  globalThis.fetch = async () => Response.json({ data: { viewer: { zones: [{}] } } });
  const DB = {
    prepare(sql) {
      let args = [];
      const statement = {
        bind: (...values) => ((args = values), statement),
        all: async () => ({ results: db.prepare(sql).all(...args) }),
        run: async () => db.prepare(sql).run(...args),
      };
      return statement;
    },
  };
  await runReleaseLoop(withSubrequestBudget({ DB, CF_API_TOKEN: "t" }));
  assert.equal(released(db), 0);
});
