// Runs the shipped page code against a small stand-in for the browser.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const hostile = "<img src=x onerror=alert(1)>";

class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.attributes = {};
    this.listeners = {};
    this.textContent = "";
    this.className = "";
    this.value = "";
    this.hidden = false;
  }
  set innerHTML(_) {
    throw new Error("innerHTML is not used");
  }
  setAttribute(name, value) {
    assert.ok(!/^on|style/.test(name), "attribute " + name);
    this.attributes[name] = value;
    if (name === "value") this.value = value;
  }
  addEventListener(name, listener) {
    this.listeners[name] = listener;
  }
  append(...nodes) {
    for (const node of nodes) assert.ok(node instanceof Element, "only elements are appended");
    this.children.push(...nodes);
  }
  replaceChildren(...nodes) {
    this.children = [];
    this.append(...nodes);
  }
  *all() {
    yield this;
    for (const child of this.children) yield* child.all();
  }
  find(test) {
    return [...this.all()].find(test);
  }
  querySelector(selector) {
    return this.find((node) => node !== this && node.className === selector.slice(1)) || null;
  }
  get text() {
    return [...this.all()].map((node) => node.textContent).join("\n");
  }
}

function page(answers, stored = {}) {
  const elements = new Map();
  const calls = [];
  const byId = (id) => {
    if (!elements.has(id)) elements.set(id, new Element("#" + id));
    return elements.get(id);
  };
  const storage = new Map(Object.entries(stored));
  const context = vm.createContext({
    document: { getElementById: byId, createElement: (tag) => new Element(tag), hidden: false },
    sessionStorage: { getItem: (k) => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, v), removeItem: (k) => storage.delete(k) },
    fetch: async (path, options) => {
      calls.push({ path, method: options.method || "GET", headers: options.headers, body: options.body && JSON.parse(options.body) });
      assert.equal(options.credentials, "omit");
      const [status, body] = answers(path, calls.at(-1)) || [404, { error: "not found" }];
      return { ok: status < 300, status, json: async () => structuredClone(body) };
    },
    setInterval() {},
  });
  vm.runInContext(fs.readFileSync(new URL("./app.js", import.meta.url), "utf8"), context);
  const settle = async () => {
    for (let i = 0; i < 20; i++) await new Promise((done) => setImmediate(done));
  };
  const click = async (label) => {
    const button = byId("detail").find((node) => node.tag === "button" && node.textContent === label);
    assert.ok(button, "no button " + label);
    await button.listeners.click();
    await settle();
  };
  return { byId, calls, storage, settle, click, run: (code) => vm.runInContext(code, context) };
}

const held = { id: "run_1", kind: "call", title: hostile, status: "needs approval", state: "AWAITING_APPROVAL", waits: true, agent: "coder", promise: "nothing was sent", reason: "amount > 100", actions: ["approve", "deny"], created_at: "2026-01-01T00:00:00Z", updated_at: "1" };
const verified = { id: "00112233445566aa", kind: "session", title: "shadow of billing", status: "ready to promote", state: "VERIFIED", waits: true, promise: "it ran on copies", actions: ["promote", "discard"], created_at: "2026-01-01T00:00:00Z", updated_at: "1" };
const unknown = { ...held, id: "run_2", status: "outcome unknown", state: "UNCERTAIN", actions: ["probe", "reconcile"] };
const done = { ...held, id: "run_3", title: "old", status: "done", state: "REPORTED", waits: false, actions: [] };
const telemetry = {
  strongest_lock: "ACCESS EXCLUSIVE",
  locks: [{ relation: "public.invoices", kind: "table", mode: "ACCESS EXCLUSIVE" }, { relation: "public.brand_new", kind: "table", mode: "SHARE", new: true }],
  rewrites: [{ relation: "public." + hostile, kind: "table" }],
  rows: [{ relation: "public.invoices", inserted: 0, updated: 7, deleted: 1 }],
  duration_ms: 12,
  omitted: 4,
};
const skipped = { ...verified, id: "00112233445566bb", status: "open", state: "OPEN", waits: false, actions: [] };
const tenantSagaID = "tenant/acme%20corp/tx-uncertain";
const tenantSaga = {
  id: tenantSagaID,
  kind: "transaction",
  title: "transaction of 2 steps",
  status: "outcome unknown",
  state: "COMPENSATION_UNCERTAIN",
  waits: true,
  tenant: "acme corp",
  promise: "compensation outcome is uncertain (1 step(s) compensated; unresolved inverse action and any remaining committed effects may persist)",
  reason: "an inverse action has no known outcome; use seigo tx repair or seigo tx resolve",
  actions: [],
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "1",
};
const pivotSaga = {
  id: "tenant/acme/tx-pivot",
  kind: "transaction",
  title: "transaction of 1 steps",
  status: "open",
  state: "OPEN",
  waits: false,
  tenant: "acme",
  promise: "passed an irreversible pivot step; backward compensation is not available and only forward recovery is allowed",
  actions: [],
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "1",
};
const abortedSaga = {
  id: "tx-aborted",
  kind: "transaction",
  title: "transaction of 2 steps",
  status: "failed",
  state: "ABORTED",
  waits: false,
  promise: "compensation aborted (0 step(s) compensated, 1 failed compensation, 1 still committed); uncompensated effects persist",
  reason: "compensation aborted; inspect steps with seigo tx status or seigo tx repair",
  actions: [],
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "1",
};
const details = {
  "00112233445566bb": { change: skipped, session: { last_verification: { passed: true, at: "2026-01-01T00:00:00Z", database_copy: { made: false, skipped: "no new " + hostile } } } },
  [tenantSagaID]: {
    change: tenantSaga,
    transaction: {
      tx_id: tenantSagaID,
      state: "COMPENSATION_UNCERTAIN",
      step_order: ["s1", "s2"],
      steps: {
        s1: { id: "s1", state: "COMPENSATED", run_id: "run_s1", compensate_action: "undo_1" },
        s2: { id: "s2", state: "COMPENSATION_UNCERTAIN", run_id: "run_s2", compensate_action: "undo_2", error_summary: "timeout " + hostile },
      },
    },
  },
  [pivotSaga.id]: {
    change: pivotSaga,
    transaction: {
      tx_id: pivotSaga.id,
      state: "OPEN",
      step_order: ["p1"],
      steps: { p1: { id: "p1", effect: "pivot", state: "COMMITTED", run_id: "run_p1" } },
    },
  },
  [abortedSaga.id]: {
    change: abortedSaga,
    transaction: {
      tx_id: abortedSaga.id,
      state: "ABORTED",
      step_order: ["a1", "a2"],
      steps: {
        a1: { id: "a1", state: "COMMITTED", run_id: "run_a1" },
        a2: { id: "a2", state: "COMPENSATION_FAILED", run_id: "run_a2", error_summary: "rejected" },
      },
    },
  },
  run_1: { change: held, run: { Inputs: { _http_body: hostile }, SemanticSnapshot: '{"policy_rev":"pr1","tool_schema_hash":""}' }, events: [{ timestamp_utc: "x", event_type: "approval_requested", summary: hostile, details: { taint_labels: "pii,secret" } }] },
  run_2: { change: unknown, run: { Inputs: {}, SemanticSnapshot: "" }, events: [] },
  run_3: { change: done, run: { Inputs: {} } },
  "00112233445566aa": {
    change: verified,
    session: {
      changes: [{ name: "1.sql", sql: hostile }],
      witness: { signature: "c2ln", issued_at: "2026-01-01T00:00:00Z", key_id: "k" },
      last_verification: { passed: true, at: "2026-01-01T00:00:00Z", database: { schema_added: ["column " + hostile], tables: { invoices: { rows_before: 3, rows_after: 2 } } }, database_copy: { made: true, base: { provider: "pg_template", source: "shop_golden" } }, migration_telemetry: telemetry, replay: { total: 2, passed: 1, regressions: [{ request: "GET /x", diffs: ["$.owes differs"] }] } },
    },
  },
};
const list = { changes: [held, verified, unknown, done], waiting: 3, truncated: false };
let ruleMode = "enforce";
let catchFalseBy = "";
const ruleSummary = () => ({
  app: "billing",
  interventions: 2,
  promotions: 10,
  interventions_per_100_promotions: 20,
  months: [{ month: "2026-01", interventions: 2, promotions: 10, interventions_per_100_promotions: 20 }],
  rules_enforcing: ruleMode === "enforce" ? 1 : 0,
  rules_observing: ruleMode === "observe" ? 1 : 0,
  rules_retired: 0,
  blocked: 3,
  observed: 1,
  catch_count: 4,
  false_reject_count: catchFalseBy ? 1 : 0,
  catches_not_counted: 0,
});
const rulesResponse = () => ({
  rules: [
    {
      id: "rule_1",
      app: "billing",
      kind: "api",
      reason_code: "bad_" + hostile,
      steward: "steward-1",
      mode: ruleMode,
      created_at: "2026-01-01T00:00:00Z",
      stats: { blocked: 3, observed: 1, catch_count: 4, false_reject_count: catchFalseBy ? 1 : 0 },
    },
  ],
});
const catchesResponse = () => ({
  catches: [
    {
      id: "run_caught_1",
      rule_id: "rule_1",
      app: "billing",
      mode: "enforce",
      surface: "proxy",
      principal: hostile,
      caught_at: "2026-01-02T00:00:00Z",
      false_reject_by: catchFalseBy,
    },
  ],
  catches_kept_per_rule: 200,
});
const server = (path, call) => {
  if (path === "/api/login") return call.body.code === "right" ? [200, { session: "s1", read_only: false }] : [401, { error: "this is not the access code" }];
  if (call.headers["X-Seigo-Studio-Session"] !== "s1") return [401, { error: "enter the access code" }];
  if (path === "/api/changes") return [200, list];
  if (path === "/api/logout") return [200, { signed_out: true }];
  if (path === "/api/rules/apps/billing/summary") return [200, ruleSummary()];
  if (path === "/api/rules/apps/billing") return [200, rulesResponse()];
  if (path === "/api/rules/rule_1/catches") return [200, catchesResponse()];
  if (path === "/api/rules/rule_1/mode") {
    ruleMode = call.body.mode;
    return [200, rulesResponse().rules[0]];
  }
  if (path === "/api/rules/rule_1/false-rejects") {
    catchFalseBy = "steward-1";
    return [200, rulesResponse().rules[0]];
  }
  const m = path.match(/^\/api\/changes\/([^/]+)(?:\/(.+))?$/);
  if (!m) return [404, { error: "not found" }];
  const id = decodeURIComponent(m[1]);
  const action = m[2];
  return action ? [200, { ok: true }] : details[id] && [200, details[id]];
};

// Without a code nothing is asked and nothing is shown.
let p = page(server);
await p.settle();
assert.equal(p.calls.length, 0);
assert.equal(p.byId("inbox").hidden, true);
assert.equal(p.byId("login").hidden, false);
p.byId("code").value = "wrong";
await p.run("signIn()");
assert.equal(p.byId("login-error").textContent, "this is not the access code");
assert.equal(p.byId("inbox").hidden, true);
p.byId("code").value = "right";
await p.run("signIn()");
await p.settle();
assert.equal(p.byId("inbox").hidden, false);
assert.equal(p.byId("code").value, "");
assert.equal(p.byId("waiting").children.length, 3);
assert.equal(p.byId("recent").children.length, 1);
assert.equal(p.byId("summary").textContent, "3 changes wait");

// The first change that waits is open. What the agent wrote is text.
let text = p.byId("detail").text;
for (const want of [hostile, "nothing was sent", "amount > 100", "pr1", "pii, secret"]) assert.ok(text.includes(want), want);

// A decision takes two clicks, and goes to its own route.
const posts = () => p.calls.filter((c) => c.method === "POST" && c.path !== "/api/login");
await p.click("Approve");
assert.equal(posts().length, 0);
assert.ok(p.byId("detail").text.includes("sends this call now, once"));
await p.run("refresh()"); // must not take the question away
assert.ok(p.byId("detail").querySelector(".confirm"));
await p.click("Approve");
assert.deepEqual([posts().at(-1).path, posts().at(-1).body], ["/api/changes/run_1/approve", {}]);
await p.click("Deny");
p.byId("detail").find((node) => node.tag === "input").value = "too much";
await p.click("Deny");
assert.deepEqual([posts().at(-1).path, posts().at(-1).body], ["/api/changes/run_1/deny", { reason: "too much" }]);

// Promoting names the verification that is on the page.
await p.run('open("00112233445566aa")');
const marked = p.byId("waiting").children.map((li) => li.children[0].attributes["aria-current"]);
assert.deepEqual(marked, ["false", "true", "false"]);
text = p.byId("detail").text;
for (const want of [hostile, "1 of 2 requests get the same answer.", "GET /x: $.owes differs", "invoices"]) assert.ok(text.includes(want), want);
for (const want of ["Made with pg_template from shop_golden.", "ACCESS EXCLUSIVE on table public.invoices", "table public." + hostile, "0 inserted, 7 updated, 1 deleted", "4 more entries"]) assert.ok(text.includes(want), want);
assert.ok(!text.split("Whole record")[0].includes("brand_new"), "nobody waits for a new table");
await p.click("Promote");
await p.click("Promote");
assert.deepEqual([posts().at(-1).path, posts().at(-1).body], ["/api/changes/00112233445566aa/promote", { seen: "c2ln" }]);

await p.run('open("00112233445566bb")');
text = p.byId("detail").text.split("Whole record")[0];
assert.ok(text.includes("Skipped: no new " + hostile + "."));
assert.ok(!text.includes("Locks and rewrites"));

await p.run('open("run_2")');
await p.click("Settle by hand");
p.byId("detail").find((node) => node.tag === "input").value = "looked";
p.byId("detail").find((node) => node.tag === "select").value = "failed";
await p.click("Settle by hand");
assert.deepEqual(posts().at(-1).body, { reason: "looked", disposition: "failed" });

// Non-default tenant sagas open with encoded IDs and show state-specific compensation evidence.
await p.run("open(" + JSON.stringify(tenantSagaID) + ")");
assert.equal(p.calls.at(-1).path, "/api/changes/" + encodeURIComponent(tenantSagaID));
text = p.byId("detail").text.split("Whole record")[0];
for (const want of ["compensation outcome is uncertain", "may persist", "acme corp", "s1: COMPENSATED", "s2: COMPENSATION_UNCERTAIN", "timeout " + hostile]) {
  assert.ok(text.includes(want), want);
}
assert.ok(!text.includes("committed steps are undone"));

await p.run("open(" + JSON.stringify(pivotSaga.id) + ")");
text = p.byId("detail").text.split("Whole record")[0];
for (const want of ["irreversible pivot", "forward recovery", "[irreversible pivot]"]) assert.ok(text.includes(want), want);

await p.run("open(" + JSON.stringify(abortedSaga.id) + ")");
text = p.byId("detail").text.split("Whole record")[0];
for (const want of ["compensation aborted", "uncompensated effects persist", "COMPENSATION_FAILED"]) assert.ok(text.includes(want), want);

// Rules view: summary, active rules, catches, mode switch, and false-reject action.
ruleMode = "enforce";
catchFalseBy = "";
await p.byId("tab-rules").listeners.click();
await p.settle();
assert.equal(p.byId("inbox").hidden, true);
assert.equal(p.byId("rules").hidden, false);
assert.equal(p.byId("rules-app").value, "billing");
await p.byId("rules-load").listeners.click();
await p.settle();
let rulesText = p.byId("rules-summary").text + "\n" + p.byId("rules-list").text;
for (const want of ["20.0", "1 enforcing, 0 observing", "rule_1 (api)", "bad_" + hostile]) assert.ok(rulesText.includes(want), want);

// Switch rule mode enforce -> observe requires confirmation.
const postsBeforeObserve = posts().length;
const switchBtn = p.byId("rules-list").find((node) => node.tag === "button" && node.textContent === "Switch to observe");
assert.ok(switchBtn, "Switch to observe button");
await switchBtn.listeners.click();
await p.settle();
assert.equal(posts().length, postsBeforeObserve, "first click must not POST observe mode");
assert.ok(p.byId("rules-list").text.includes("stops this rule from blocking live traffic"));
const confirmObserveBtn = p.byId("rules-list").find((node) => node.tag === "button" && node.textContent === "Confirm switch to observe");
assert.ok(confirmObserveBtn, "Confirm switch to observe button");
await confirmObserveBtn.listeners.click();
await p.settle();
assert.deepEqual([posts().at(-1).path, posts().at(-1).body], ["/api/rules/rule_1/mode", { mode: "observe" }]);
assert.ok(p.byId("rules-summary").text.includes("0 enforcing, 1 observing"));

// Show catches and mark a false reject (also requires confirmation).
const catchesBtn = p.byId("rules-list").find((node) => node.tag === "button" && node.textContent === "Show catches");
assert.ok(catchesBtn, "Show catches button");
await catchesBtn.listeners.click();
await p.settle();
assert.ok(p.byId("rules-list").text.includes("run_caught_1"));
assert.ok(p.byId("rules-list").text.includes(hostile));
const postsBeforeFalse = posts().length;
const falseBtn = p.byId("rules-list").find((node) => node.tag === "button" && node.textContent === "Mark false reject");
assert.ok(falseBtn, "Mark false reject button");
await falseBtn.listeners.click();
await p.settle();
assert.equal(posts().length, postsBeforeFalse, "first click must not POST false reject");
assert.ok(p.byId("rules-list").text.includes("cannot be undone"));
const confirmFalseBtn = p.byId("rules-list").find((node) => node.tag === "button" && node.textContent === "Confirm false reject");
assert.ok(confirmFalseBtn, "Confirm false reject button");
await confirmFalseBtn.listeners.click();
await p.settle();
assert.deepEqual([posts().at(-1).path, posts().at(-1).body], ["/api/rules/rule_1/false-rejects", { catch_id: "run_caught_1" }]);
assert.ok(p.byId("rules-list").text.includes("marked by steward-1"));

// A refusal is shown, and the change stays.
p = page((path, call) => (path.endsWith("/approve") ? [409, { error: "it no longer waits" }] : server(path, call)), { "seigo-studio-session": "s1" });
await p.settle();
await p.click("Approve");
await p.click("Approve");
assert.ok(p.byId("detail").text.includes("it no longer waits"));

// Read-only: no buttons that decide (in changes or rules).
p = page(server, { "seigo-studio-session": "s1", "seigo-studio-session-read-only": "true" });
await p.settle();
assert.ok(!p.byId("detail").find((node) => node.tag === "button" && node.textContent === "Approve"));
assert.equal(p.byId("mode").hidden, false);
await p.run('loadRules("billing")');
await p.settle();
assert.ok(!p.byId("rules-list").find((node) => node.tag === "button" && node.textContent.startsWith("Switch to")));

// Signing out ends the session in Studio, and leaves nothing on the page.
p = page(server, { "seigo-studio-session": "s1" });
await p.settle();
assert.equal(p.byId("leave").hidden, false);
await p.byId("leave").listeners.click();
await p.settle();
assert.deepEqual([p.calls.at(-1).method, p.calls.at(-1).path, p.calls.at(-1).headers["X-Seigo-Studio-Session"]], ["POST", "/api/logout", "s1"]);
assert.equal(p.storage.has("seigo-studio-session"), false);
assert.deepEqual([p.byId("inbox").hidden, p.byId("login").hidden, p.byId("leave").hidden], [true, false, true]);
for (const id of ["summary", "waiting", "recent", "detail"]) assert.equal(p.byId(id).text.trim(), "", id);
assert.equal(p.byId("login-error").textContent, "");

// If Studio does not confirm it, the page says so.
p = page((path, call) => (path === "/api/logout" ? [500, { error: "no" }] : server(path, call)), { "seigo-studio-session": "s1" });
await p.settle();
await p.byId("leave").listeners.click();
await p.settle();
assert.equal(p.byId("inbox").hidden, true);
assert.ok(p.byId("login-error").textContent.includes("did not confirm"));

// An ended session goes back to the code.
p = page(server, { "seigo-studio-session": "old" });
await p.settle();
assert.equal(p.byId("inbox").hidden, true);
assert.equal(p.storage.has("seigo-studio-session"), false);

console.log("PASS studio page: login, inbox, two-step decisions, sign-out, literal hostile data, read-only");
