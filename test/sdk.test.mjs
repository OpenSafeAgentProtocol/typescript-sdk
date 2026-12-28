import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { buildManifest, buildActionProposal, computeManifestFingerprint, latestStatus, mayChangeNow, OSAPClient, signRequestHeaders } from "../dist/index.mjs";

test("manifest fingerprint matches Python canonical SHA-256 byte-for-byte", () => {
  const fp = computeManifestFingerprint({
    provider: "microsoft_foundry",
    endpoint: "https://contoso-foundry.services.ai.azure.com/api/projects/orders-prod",
    agent_name: "orders-sre-analyst",
    agent_version: "1.0.0",
    auth_mode: "entra_federated",
    capabilities: ["apps.update_env_vars", "apps.probe_health", "apps.diff_env_config", "apps.restart_revision"],
  });
  // Exact cross-language parity with conformance/sample-manifest.json
  assert.equal(fp, "7e01a081178595a5ce9c81bdb60a3f776721060407d0a4a2fb108b422afa2374");
});

test("buildManifest sets OSAP v1.0 defaults and deterministic fingerprint", () => {
  const m = buildManifest({
    agent_id: "contoso.checkout",
    agent_name: "checkout-sre",
    vendor: "Contoso",
    provider: "a2a_v1",
    agent_version: "1.0.0",
    endpoint: "https://checkout-sre.contoso.com/a2a/",
    allowed_resources: ["checkout-*"],
    capabilities: ["apps.restart_revision"],
  });
  assert.equal(m.osap_version, "1.0");
  assert.equal(m.write_posture, "zero_direct_write");
  assert.equal(m.manifest_fingerprint.length, 64);
});

test("signRequestHeaders computes valid neutral X-OSAP HMAC-SHA256 with timestamp and nonce", () => {
  const prop = buildActionProposal({
    agent_key: "checkout-sre",
    capability: "apps.restart_revision",
    target_resource: "checkout-api",
    rationale: "HTTP 503 confirmed.",
    rollback_plan: "Shift traffic to prior revision.",
  });
  const raw = JSON.stringify(prop);
  const hdrs = signRequestHeaders("checkout-sre", "secret-123", raw);
  const expected = "sha256=" + crypto.createHmac("sha256", "secret-123").update(`${hdrs["X-OSAP-Timestamp"]}.${raw}`, "utf8").digest("hex");
  assert.equal(hdrs["X-OSAP-Signature"], expected);
  assert.equal(hdrs["X-OSAP-Agent"], "checkout-sre");
});

test("OSAPClient target-only submitFinding calls canonical route", async () => {
  const seen = [];
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, body: chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : null });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const cli = new OSAPClient({ baseUrl: `http://127.0.0.1:${srv.address().port}`, tenantId: "t1", agentKey: "checkout-sre", hmacSecret: "sec" });
    const res = await cli.submitFinding({ targetResource: "orders-api", summary: "Pool exhausted" });
    assert.equal(res.ok, true);
    assert.equal(seen[0].url, "/osap/v1/t1/findings");
    assert.equal(seen[0].body.target_resource, "orders-api");
    assert.equal(seen[0].body.case_reference, undefined);
  } finally {
    srv.close();
  }
});

test("OSAPClient waits for its permit, ends it, and halts when it is blocked", async () => {
  const opened = { state: "open", may_change_now: true, until: "2999-01-01T00:00:00Z" };
  const answers = [[200, { state: "waiting_for_approval", may_change_now: false }], [200, opened], [200, { state: "closing", may_change_now: false }],
    [200, { state: "refused", may_change_now: false, next: "A person refused it." }], [403, { detail: "EXTERNAL_AGENT_BLOCKED: Agent status is 'quarantined'." }]];
  const seen = [];
  const srv = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      seen.push(`${req.method} ${req.url}`);
      const [code, body] = answers.shift();
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    });
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const cli = new OSAPClient({ baseUrl: `http://127.0.0.1:${srv.address().port}`, tenantId: "t1", agentKey: "checkout-sre", hmacSecret: "sec" });
    assert.deepEqual(await cli.waitForPermit("prm_1", { pauseMs: 1 }), opened);
    await cli.reportDone("prm_1", "Restarted it.");
    assert.deepEqual(seen, ["GET /osap/v1/t1/permits/prm_1?wait=20", "GET /osap/v1/t1/permits/prm_1?wait=20", "POST /osap/v1/t1/permits/prm_1/done"]);
    await assert.rejects(cli.waitForPermit("prm_1", { pauseMs: 1 }), /A person refused it/);
    await assert.rejects(cli.permitStatus("prm_1"), /EXTERNAL_AGENT_BLOCKED/);
    assert.equal(cli.contained, true);
  } finally {
    srv.close();
  }
  assert.equal(mayChangeNow({ ...opened, until: "2020-01-01T00:00:00Z" }), false);
  assert.equal(mayChangeNow({ state: "open", may_change_now: true }), false);
  assert.equal(mayChangeNow({ ...opened, state: "closing" }), false);
});

test("OSAPClient reports its use as numbers, and a wrong record never leaves the agent", async () => {
  const records = [{ id: "call-1", model: "example-model", tokens_in: 5200, tokens_out: 900 }, { id: "job-1", work_seconds: 640, investigations: 1 }];
  const answers = [[200, { accepted: 2, already_known: 0 }], [422, { detail: "INVALID_USAGE: words" }]];
  const seen = [];
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push([req.method, req.url, req.headers.authorization, JSON.parse(Buffer.concat(chunks).toString("utf8"))]);
      const [code, body] = answers.shift();
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    });
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const cli = new OSAPClient({ baseUrl: `http://127.0.0.1:${srv.address().port}`, tenantId: "t1", agentKey: "checkout-sre", oidcBearerToken: "own" });
    assert.deepEqual(await cli.reportUsage(records), { accepted: 2, already_known: 0 });
    assert.deepEqual(seen, [["POST", "/osap/v1/t1/usage", "Bearer own", { records }]]);
    for (const bad of [[], [{ ...records[1], prompt: "hello" }], [{ work_seconds: 5 }], [{ id: "a", tokens_in: 5 }], [{ id: "a", tokens_in: 5, work_seconds: 5 }], [{ id: "a", model: "m" }], Array(501).fill(records[1])]) {
      await assert.rejects(cli.reportUsage(bad), /usage re/);
    }
    assert.equal(seen.length, 1);
    await assert.rejects(cli.reportUsage(records), /422.*INVALID_USAGE/);
    assert.equal(cli.contained, false);
  } finally {
    srv.close();
  }
});

test("open operations are read to the end or not at all, and an older status changes nothing", async () => {
  const op = { profile: "osap.outcome.v1", case_reference: "case_42", business_operation_id: "op_01", proposal_id: "prop_01", actuation_id: "act_01", attempt_ids: ["try_01"], revision: 3, evidence_version: 1,
    execution_outcome: "unknown", hold_active: true, risk_acceptance: "none", capabilities: { find: true, refuses_repeat: false, result: true, state: false }, poll_after_seconds: 60 };
  const second = { ...op, actuation_id: "act_02" };
  const empty = { profile: "osap.outcome.v1", operations: [] };
  const firstPage = { ...empty, operations: [op], next_cursor: "c1" };
  const lastPage = { ...empty, operations: [second] };
  const settled = { ...op, revision: 4, evidence_version: 2, execution_outcome: "confirmed_applied", hold_active: false };
  const expired = [410, { code: "CURSOR_EXPIRED", message: "Start again." }];
  let answers = [];
  let seen = [];
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push([req.method, req.url, JSON.parse(Buffer.concat(chunks).toString("utf8"))]);
      const [code, body] = answers.shift() ?? [500, {}];
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    });
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const cli = new OSAPClient({ baseUrl: `http://127.0.0.1:${srv.address().port}`, tenantId: "t1", agentKey: "checkout-sre", oidcBearerToken: "own" });
    const ask = async (given, call = () => cli.listOpenOperations("case_42")) => {
      answers = given.map((g) => (Array.isArray(g) && typeof g[0] === "number" ? g : [200, g]));
      seen = [];
      const result = await call();
      assert.equal(answers.length, 0);
      return result;
    };
    assert.deepEqual(await ask([empty]), []);
    assert.deepEqual(await ask([firstPage, lastPage]), [op, second]);
    const plain = { case_reference: "case_42", include_resolved: false, limit: 25 };
    assert.deepEqual(seen, [["POST", "/osap/v1/t1/operations/list", plain], ["POST", "/osap/v1/t1/operations/list", { ...plain, cursor: "c1" }]]);
    assert.deepEqual(await ask([firstPage, expired, firstPage, lastPage]), [op, second]);
    assert.deepEqual(seen.map(([, , body]) => body.cursor), [undefined, "c1", undefined, "c1"]);
    for (const broken of [[{ operations: [] }], [{}], [[]], [{ ...empty, profile: "osap.outcome.v2" }], [{ ...empty, operations: null }], [{ ...empty, next_cursor: null }], [{ ...empty, operations: [{ ...op, hold_active: false }] }],
      [firstPage, { operations: [] }], [firstPage, firstPage], [firstPage, { ...empty, next_cursor: "c1" }], [{ ...empty, operations: [second, op] }], [{ ...empty, operations: [{ ...op, case_reference: "case_43" }] }],
      [firstPage, expired, firstPage, expired, firstPage, expired]]) {
      await assert.rejects(ask(broken), /UNRELIABLE_OUTCOME/, JSON.stringify(broken));
    }
    for (const [code, name] of [[404, "OPERATION_NOT_FOUND"], [410, "CURSOR_EXPIRED"], [503, "OUTCOME_UNAVAILABLE"], [400, "A_CODE_FROM_LATER"]]) {
      await assert.rejects(ask([[code, { code: name, message: "" }]]), new RegExp(`HTTP ${code}.*${name}`)); // never an empty list
    }
    await assert.rejects(ask([firstPage, [503, { code: "OUTCOME_UNAVAILABLE", message: "" }]]), /OUTCOME_UNAVAILABLE/);

    const read = (known) => () => cli.operationStatus("case_42", "act_01", known);
    assert.deepEqual(await ask([settled], read(op)), settled);
    assert.deepEqual(await ask([op], read(settled)), settled);
    assert.equal((await ask([{ ...op, from_later: 1 }], read())).revision, 3);
    for (const [wrong, known] of [[{ ...op, evidence_version: 2 }, op], [second], [{ ...op, case_reference: "case_43" }], [{}]]) {
      await assert.rejects(ask([wrong], read(known)), /UNRELIABLE_OUTCOME/);
    }
    assert.throws(() => latestStatus(op, second), /UNRELIABLE_OUTCOME/);

    const said = { profile: "osap.outcome.v1", actuation_id: "act_01", submission_id: "n1", status: "accepted_for_review" };
    const send = () => cli.submitEvidence({ caseReference: "case_42", actuationId: "act_01", evidenceRef: "ev_01", submissionId: "n1" });
    assert.deepEqual(await ask([said], send), said);
    assert.deepEqual(seen, [["POST", "/osap/v1/t1/operations/evidence", { case_reference: "case_42", actuation_id: "act_01", evidence_ref: "ev_01", submission_id: "n1" }]]);
    for (const wrong of [{}, { ...said, submission_id: "n2" }, { ...said, status: "confirmed_applied" }]) await assert.rejects(ask([wrong], send), /UNRELIABLE_OUTCOME/);
    await assert.rejects(ask([[403, { code: "CONTAINED", message: "Stopped." }]]), /CONTAINED/);
    assert.equal(cli.contained, true);
  } finally {
    srv.close();
  }
});
