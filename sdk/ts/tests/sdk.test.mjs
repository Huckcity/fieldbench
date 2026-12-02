import test from "node:test";
import assert from "node:assert/strict";

import {
  FieldbenchHubClient,
  FieldbenchHubError,
  SDK_VERSION,
  StlSuiteBuilder,
} from "../src/index.ts";

function makeJsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

test("SDK version matches package version 0.2.0", () => {
  assert.equal(SDK_VERSION, "0.2.0");
});

test("StlSuiteBuilder builds canonical EV-600 .fbt syntax", () => {
  const fbt = new StlSuiteBuilder("EV Safety", "HIL smoke checks")
    .always("BMS.PackTemp <= 60.0", {
      name: "Thermal",
      unit: "°C",
      severity: "critical",
      description: "Cell thermal ceiling",
    })
    .latency("BrakePedal > 0.2", "BrakeLight == 1", {
      withinMs: 50,
      name: "Brake Latency",
    })
    .toFbt();

  assert.match(fbt, /^suite "EV Safety"\n/);
  assert.match(fbt, /description "HIL smoke checks"\n/);
  assert.match(fbt, /assert "Thermal" \[unit="°C", severity="critical"\]:\n/);
  assert.match(fbt, /  description "Cell thermal ceiling"\n/);
  assert.match(fbt, /  always \(BMS\.PackTemp <= 60\.0\)\n/);
  assert.match(
    fbt,
    /  always \(rise\(BrakePedal > 0\.2\) -> eventually\[0ms, 50ms\] \(BrakeLight == 1\)\)\n/,
  );
});

test("StlSuiteBuilder supports fall/level latency edges and minMs", () => {
  const suite = new StlSuiteBuilder("Latency Edges")
    .latency("BrakePedal > 0.2", "BrakeLight == 0", {
      withinMs: 100,
      edge: "fall",
      name: "Brake Release",
    })
    .latency("BMS.FaultFlag == 1", "BMS.ContactorClosed == 0", {
      withinMs: 50,
      minMs: 5,
      edge: "level",
      name: "Contactor Cutoff",
    })
    .toSuite();

  assert.equal(suite.assertions.length, 2);
  assert.equal(
    suite.assertions[0].formula,
    "always (fall(BrakePedal > 0.2) -> eventually[0ms, 100ms] (BrakeLight == 0))",
  );
  assert.equal(
    suite.assertions[1].formula,
    "always (BMS.FaultFlag == 1 -> eventually[5ms, 50ms] (BMS.ContactorClosed == 0))",
  );
});

test("StlSuiteBuilder supports all temporal and CAN bus predicates", () => {
  const fbt = new StlSuiteBuilder("Bus Suite")
    .bounds("BMS.PackVoltage", { lo: 300, hi: 450, name: "HV Band", unit: "V" })
    .rateLimit("BMS.PackTemp", 5.0, { name: "Thermal Rate", unit: "°C/s" })
    .rateLimit("Inverter.Torque", 400, { name: "Torque Slew", absolute: true })
    .busLoadBelow(0, 70, { name: "CAN0 Load" })
    .cycleJitterBelow(0x100, 2, { name: "VCU Jitter" })
    .cyclePeriodWithin(0x200, 25, { name: "BMS Period" })
    .aliveCounter(0x100, "AliveCounter", { name: "VCU E2E" })
    .framePresent(0x100, { minCount: 10, name: "VCU Heartbeat" })
    .until("Precharge == 1", "Contactor == 1", {
      name: "Precharge",
      interval: ["0ms", "2s"],
    })
    .since("Drive == 1", "KeyOn == 1", { name: "Key Interlock" })
    .historically("Fault == 0", { name: "Clean History", interval: ["0ms", "500ms"] })
    .once("CalOk == 1", { name: "Calibrated" })
    .eventually("Ready == 1", { name: "Boot Ready", interval: ["0ms", "1s"] })
    .toFbt();

  assert.ok(fbt.includes("always (BMS.PackVoltage >= 300 and BMS.PackVoltage <= 450)"));
  assert.ok(fbt.includes("always (deriv(BMS.PackTemp) <= 5)"));
  assert.ok(fbt.includes("always (abs(deriv(Inverter.Torque)) <= 400)"));
  assert.ok(fbt.includes("always (bus_load(0) < 70)"));
  assert.ok(fbt.includes("always (cycle_jitter(0x100) < 2ms)"));
  assert.ok(fbt.includes("always (cycle_period(0x200) <= 25ms)"));
  assert.ok(fbt.includes('always (alive_ok(0x100, "AliveCounter"))'));
  assert.ok(fbt.includes("frame_present(0x100) and frame_count(0x100) >= 10"));
  assert.ok(fbt.includes("until[0ms, 2s] (Precharge == 1, Contactor == 1)"));
  assert.ok(fbt.includes("since (Drive == 1, KeyOn == 1)"));
  assert.ok(fbt.includes("historically[0ms, 500ms] (Fault == 0)"));
  assert.ok(fbt.includes("once (CalOk == 1)"));
  assert.ok(fbt.includes("eventually[0ms, 1s] (Ready == 1)"));
});

test("StlSuiteBuilder escapes special characters and serializes JSON", () => {
  const builder = new StlSuiteBuilder('Suite "Q\\1"')
    .describe("Line1\nLine2")
    .always("Sig <= 1", { name: 'Assert "A"', description: "Tab\there" });

  const fbt = builder.toFbt();
  assert.ok(fbt.includes('suite "Suite \\"Q\\\\1\\""'));
  assert.ok(fbt.includes('description "Line1\\nLine2"'));
  assert.ok(fbt.includes('assert "Assert \\"A\\"":'));
  assert.ok(fbt.includes('  description "Tab\\there"'));

  const parsed = JSON.parse(builder.toJson());
  assert.equal(parsed.name, 'Suite "Q\\1"');
  assert.equal(parsed.assertions.length, 1);
  assert.equal(parsed.assertions[0].name, 'Assert "A"');
});

test("StlSuiteBuilder rejects invalid arguments", () => {
  assert.throws(() => new StlSuiteBuilder("   "), RangeError);
  assert.throws(
    () => new StlSuiteBuilder("S").bounds("A", { name: "NoBounds" }),
    RangeError,
  );
  assert.throws(
    () => new StlSuiteBuilder("S").bounds("A", { name: "Inverted", lo: 10, hi: 5 }),
    RangeError,
  );
  assert.throws(
    () => new StlSuiteBuilder("S").latency("A > 0", "B > 0", { withinMs: 5, minMs: 10 }),
    RangeError,
  );
  assert.throws(
    () => new StlSuiteBuilder("S").cycleJitterBelow(0x2000_0000, 2, { name: "BadId" }),
    RangeError,
  );
  assert.throws(
    () => new StlSuiteBuilder("S").busLoadBelow(256, 70, { name: "BadCh" }),
    RangeError,
  );
});

test("FieldbenchHubClient runs health, login, project, upload, assert, and share flow", async () => {
  const requests = [];
  const queue = [
    makeJsonResponse({ status: "ok", version: "0.2.0" }),
    makeJsonResponse({ token: "jwt_hub_token_99", email: "hil@example.com" }),
    makeJsonResponse({ id: "proj_ev600", name: "EV-600" }),
    makeJsonResponse([{ id: "proj_ev600", name: "EV-600" }]),
    makeJsonResponse({ id: "sch_01", filename: "ev600.dbc" }),
    makeJsonResponse({ id: "tr_01", filename: "run.blf" }),
    makeJsonResponse({
      report: {
        suite_name: "EV Safety",
        generated_at: "2026-12-02T01:00:00Z",
        trace_duration_ns: 10_000_000_000,
        frame_count: 1000,
        passed: 2,
        failed: 0,
        inconclusive: 0,
        total_eval_us: 84,
        verdicts: [],
      },
    }),
    makeJsonResponse({ share_token: "sh_xyz", kind: "trace" }),
  ];

  const fakeFetch = async (url, init = {}) => {
    requests.push({
      url: String(url),
      method: init.method ?? "GET",
      headers: init.headers ?? {},
      body: init.body ? JSON.parse(String(init.body)) : null,
    });
    return queue.shift();
  };

  const hub = new FieldbenchHubClient({
    baseUrl: "http://127.0.0.1:8080/",
    fetchImpl: fakeFetch,
  });

  const health = await hub.health();
  assert.equal(health.status, "ok");
  assert.equal(requests[0].url, "http://127.0.0.1:8080/api/v1/health");
  assert.equal(requests[0].headers.Authorization, undefined);

  await hub.login("hil@example.com", "pw123");
  assert.equal(hub.token, "jwt_hub_token_99");

  const proj = await hub.createProject("EV-600", "HIL bench");
  assert.equal(proj.id, "proj_ev600");
  assert.equal(requests[2].headers.Authorization, "Bearer jwt_hub_token_99");

  const projects = await hub.listProjects();
  assert.equal(projects.length, 1);

  await hub.uploadSchema("proj_ev600", "ev600.dbc", 'VERSION ""\n');
  assert.equal(requests[4].body.filename, "ev600.dbc");

  const blfBytes = new Uint8Array([0x4c, 0x4f, 0x47, 0x47, 0x01, 0x02]);
  await hub.uploadTrace("proj_ev600", "run.blf", blfBytes, "sch_01");
  assert.equal(
    requests[5].body.content_base64,
    Buffer.from(blfBytes).toString("base64"),
  );
  assert.equal(requests[5].body.schema_id, "sch_01");

  const fbt = new StlSuiteBuilder("EV Safety")
    .always("BMS.PackTemp <= 60", { name: "Thermal" })
    .toFbt();
  const report = await hub.runAssert("proj_ev600", "tr_01", fbt, {
    schemaId: "sch_01",
    dtMs: 10,
  });
  assert.equal(report.passed, 2);
  assert.equal(report.failed, 0);
  assert.equal(requests[6].body.dt_ms, 10);

  const share = await hub.getShare("sh_xyz");
  assert.equal(share.kind, "trace");
  assert.equal(requests[7].url, "http://127.0.0.1:8080/api/v1/shares/sh_xyz");
});

test("FieldbenchHubClient URL-encodes project/share tokens and propagates HTTP errors", async () => {
  const seenUrls = [];
  const hub = new FieldbenchHubClient({
    baseUrl: "https://hub.fieldbench.dev",
    token: "tok_1",
    fetchImpl: async (url) => {
      seenUrls.push(String(url));
      return makeJsonResponse({ error: "cross-tenant access denied" }, 403);
    },
  });

  await assert.rejects(
    () => hub.getShare("org/secret token"),
    (err) => {
      assert.ok(err instanceof FieldbenchHubError);
      assert.equal(err.status, 403);
      assert.match(err.message, /cross-tenant access denied/);
      return true;
    },
  );
  assert.equal(
    seenUrls[0],
    "https://hub.fieldbench.dev/api/v1/shares/org%2Fsecret%20token",
  );
});

test("FieldbenchHubClient handles invalid JSON and token clearing", async () => {
  const hub = new FieldbenchHubClient({
    token: "initial",
    fetchImpl: async () => new Response("<html>bad gateway</html>", { status: 200 }),
  });
  hub.setToken(null);
  assert.equal(hub.token, null);

  await assert.rejects(
    () => hub.health(),
    (err) => err instanceof FieldbenchHubError && /invalid JSON/.test(err.message),
  );
});

test("FieldbenchHubClient accepts unwrapped AssertionSuiteReport from runAssert", async () => {
  const hub = new FieldbenchHubClient({
    fetchImpl: async () =>
      makeJsonResponse({
        suite_name: "Direct",
        generated_at: "2026-12-02T01:05:00Z",
        trace_duration_ns: 2_000_000_000,
        frame_count: 200,
        passed: 1,
        failed: 0,
        inconclusive: 0,
        total_eval_us: 35,
        verdicts: [],
      }),
  });
  const rep = await hub.runAssert("p1", "t1", 'suite "Direct"\nassert "Ok":\n  true\n');
  assert.equal(rep.suite_name, "Direct");
  assert.equal(rep.passed, 1);
});

test("FieldbenchHubClient handles empty 204/200 response bodies cleanly", async () => {
  const hub = new FieldbenchHubClient({
    fetchImpl: async () => new Response("", { status: 200 }),
  });
  const res = await hub.health();
  assert.deepEqual(res, {});
});

test("FieldbenchHubClient accepts access_token alias on login", async () => {
  const hub = new FieldbenchHubClient({
    fetchImpl: async () => makeJsonResponse({ access_token: "acc_tok_42" }),
  });
  await hub.login("ci@fieldbench.dev", "secret");
  assert.equal(hub.token, "acc_tok_42");
});

test("StlSuiteBuilder supports bounded always, raw formula, and default latency name", () => {
  const builder = new StlSuiteBuilder("Bounded")
    .always("BMS.PackVoltage >= 320", {
      name: "Startup",
      interval: ["100ms", "500ms"],
    })
    .latency("Brake > 0.2", "Light == 1", { withinMs: 50 })
    .raw("frame_present(0x200) and not (Fault == 1)", { name: "RawCheck" });

  const suite = builder.toSuite();
  assert.equal(suite.assertions.length, 3);
  assert.equal(suite.assertions[0].formula, "always[100ms, 500ms] (BMS.PackVoltage >= 320)");
  assert.match(suite.assertions[1].name, /50ms/);
  assert.equal(suite.assertions[2].formula, "frame_present(0x200) and not (Fault == 1)");
});

test("StlSuiteBuilder rejects empty assertion names, empty formulas, and bad intervals", () => {
  assert.throws(
    () => new StlSuiteBuilder("S").raw("true", { name: "   " }),
    RangeError,
  );
  assert.throws(
    () => new StlSuiteBuilder("S").raw("   ", { name: "EmptyFormula" }),
    RangeError,
  );
  assert.throws(
    () =>
      new StlSuiteBuilder("S").always("true", {
        name: "BadIv",
        interval: ["0ms", "  "],
      }),
    RangeError,
  );
  assert.throws(
    () => new StlSuiteBuilder("S").aliveCounter(0x100, "  ", { name: "NoSig" }),
    RangeError,
  );
  assert.throws(
    () => new StlSuiteBuilder("S").framePresent(0x100, { name: "NegCount", minCount: -1 }),
    RangeError,
  );
});

test("StlSuiteBuilder toSuite returns defensive copies of assertions", () => {
  const builder = new StlSuiteBuilder("CopySafe").always("X > 0", { name: "Pos" });
  const first = builder.toSuite();
  first.assertions[0].name = "Mutated";
  const second = builder.toSuite();
  assert.equal(second.assertions[0].name, "Pos");
});

