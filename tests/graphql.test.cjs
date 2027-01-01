const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const ts = require("typescript");

require.extensions[".ts"] = (module, filename) => {
  const source = fs.readFileSync(filename, "utf8");
  module._compile(ts.transpile(source, { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }), filename);
};

const { queryAnalysis } = require("../src/graphql.ts");
const { cfApi, SubrequestBudgetError, withSubrequestBudget } = require("../src/cf.ts");
const { judgeIp } = require("../src/ai.ts");
const { runAnalysisLoop } = require("../src/analyze.ts");

const confidence = { count: { estimate: 5, lower: 3, upper: 7, sampleSize: 4 } };
const firewall = { clientIP: "192.0.2.1", clientAsn: "123", userAgent: "agent" };
const failed = { dimensions: { clientIP: "192.0.2.1", edgeResponseStatus: 404, clientRequestPath: "/bad" }, confidence };
const volume = { dimensions: { clientIP: "192.0.2.1" }, confidence };

test("analysis uses one aliased GraphQL query and flattens all datasets", async () => {
  const original = global.fetch;
  let calls = 0;
  global.fetch = async (_url, init) => {
    calls++;
    const body = JSON.parse(init.body);
    for (const alias of ["firewall", "failed", "probes", "volumes"]) {
      assert.match(body.query, new RegExp(`\\b${alias}:`));
    }
    return Response.json({ data: { viewer: { zones: [{ firewall: [firewall], failed: [failed], probes: [failed], volumes: [volume] }] } } });
  };
  try {
    const [fw, failures, probes, volumes] = await queryAnalysis({ CF_API_TOKEN: "test" }, "zone", "start", "end");
    assert.equal(calls, 1);
    assert.equal(fw[0].clientASN, 123);
    assert.equal(fw[0].count.lower, 1);
    assert.equal(failures[0].count.lower, 3);
    assert.equal(probes[0].clientRequestPath, "/bad");
    assert.equal(volumes[0].clientIP, "192.0.2.1");
  } finally {
    global.fetch = original;
  }
});

test("missing zone or aliased groups fails rather than looking like zero traffic", async () => {
  const original = global.fetch;
  try {
    global.fetch = async () => Response.json({ data: { viewer: { zones: [{ firewall: [] }] } } });
    await assert.rejects(queryAnalysis({ CF_API_TOKEN: "test" }, "zone", "start", "end"), /missing failed groups/);
    global.fetch = async () => Response.json({ data: { viewer: { zones: [] } } });
    await assert.rejects(queryAnalysis({ CF_API_TOKEN: "test" }, "zone", "start", "end"), /missing firewall events/);
    global.fetch = async () => Response.json({});
    await assert.rejects(queryAnalysis({ CF_API_TOKEN: "test" }, "zone", "start", "end"), /missing data/);
  } finally {
    global.fetch = original;
  }
});

test("external request budget stops before the free-tier limit", async () => {
  const original = global.fetch;
  let calls = 0;
  global.fetch = async () => {
    calls++;
    return Response.json({ success: true, result: {} });
  };
  try {
    const env = withSubrequestBudget({ CF_API_TOKEN: "test" });
    for (let i = 0; i < 45; i++) await cfApi(env, "/test");
    await assert.rejects(cfApi(env, "/test"), SubrequestBudgetError);
    assert.equal(calls, 45);
    await cfApi(withSubrequestBudget({ CF_API_TOKEN: "test" }), "/test");
    assert.equal(calls, 46);
  } finally {
    global.fetch = original;
  }
});

test("AI failures are not returned as benign verdicts", async () => {
  const env = { AI: { run: async () => { throw new Error("unavailable"); } } };
  await assert.rejects(judgeIp(env, { zoneId: "zone", ip: "192.0.2.1" }), /unavailable/);
});

test("analysis combines zone queries and only classifies ASN for eligible traffic", async () => {
  const original = global.fetch;
  const calls = [];
  const eligible = { clientIP: "192.0.2.1", clientAsn: 123, userAgent: "agent" };
  const harmless = { clientIP: "192.0.2.2", clientAsn: 456, userAgent: "agent" };
  const count = { count: { estimate: 100, lower: 100, upper: 100, sampleSize: 100 } };
  global.fetch = async (url) => {
    calls.push(url);
    if (url.includes("/zones?")) return Response.json({ success: true, result: [{ id: "zone", name: "example" }] });
    if (url.endsWith("/graphql")) return Response.json({ data: { viewer: { zones: [{
      firewall: [eligible, harmless],
      failed: [{ dimensions: { clientIP: eligible.clientIP, edgeResponseStatus: 404, clientRequestPath: "/bad" }, confidence: count }],
      probes: [],
      volumes: [eligible, harmless].map(({ clientIP }) => ({ dimensions: { clientIP }, confidence: count })),
    }] } } });
    if (url.endsWith("/radar/entities/asns/123")) return Response.json({ success: true, result: { type: "ORGANIZATION" } });
    throw new Error(`unexpected request: ${url}`);
  };
  const DB = { prepare: () => {
    const statement = { bind: () => statement, first: async () => null, run: async () => ({}) };
    return statement;
  } };
  const env = withSubrequestBudget({
    CF_API_TOKEN: "test", DB,
    AI: { run: async () => ({ malicious: false, score: 0, reason: "benign" }) },
  });
  try {
    await runAnalysisLoop(env);
    assert.equal(calls.length, 3);
    assert.ok(calls.some((url) => url.endsWith("/radar/entities/asns/123")));
  } finally {
    global.fetch = original;
  }
});
