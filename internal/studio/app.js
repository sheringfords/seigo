"use strict";
// Everything that comes from the server goes into the page as text: an agent
// chose much of it.

const byId = (id) => document.getElementById(id);
const KEY = "seigo-studio-session";
let session = sessionStorage.getItem(KEY) || "";
let readOnly = sessionStorage.getItem(KEY + "-read-only") === "true";
let selected = "";
let shown = ""; // the version of the selected change that is on the page
let busy = false;
let latest = null; // the list that is on the page
let view = "changes";
let rulesApp = "";
let rulesData = null; // { summary, rules }
let pendingRuleAction = null; // { kind: "mode"|"false-reject", ruleID, mode?, catchID? }
const catchesByRule = new Map();

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value === undefined || value === null) continue;
    if (name === "text") node.textContent = String(value);
    else if (name === "class") node.className = value;
    else if (name === "click") node.addEventListener("click", value);
    else node.setAttribute(name, value);
  }
  node.append(...children.filter((child) => child));
  return node;
}

class Refused extends Error {
  constructor(status, body) {
    super(reasonOf(body) || "The request failed (HTTP " + status + ").");
    this.status = status;
  }
}

function reasonOf(body) {
  if (!body) return "";
  const failures = body.session && body.session.last_verification && body.session.last_verification.failures;
  return [body.detail || body.error, ...(failures || [])].filter((x) => typeof x === "string").join(". ");
}

async function ask(path, body) {
  const used = session;
  const options = { cache: "no-store", credentials: "omit", headers: { "X-Seigo-Studio-Session": used } };
  if (body) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  let answer = null;
  try {
    answer = await response.json();
  } catch {
    // reported below
  }
  if (response.status === 401 && path !== "/api/login" && used === session) forget();
  if (!response.ok || !answer) throw new Refused(response.status, answer);
  return answer;
}

// forget ends the session on this page only.
function forget() {
  session = selected = shown = rulesApp = "";
  latest = rulesData = pendingRuleAction = null;
  view = "changes";
  catchesByRule.clear();
  sessionStorage.removeItem(KEY);
  byId("summary").textContent = "";
  byId("rules-error").textContent = "";
  for (const id of ["waiting", "recent", "detail", "rules-summary", "rules-list"]) byId(id).replaceChildren();
  show();
}

// signOut ends it in Studio too, so that a copy of it opens nothing.
async function signOut() {
  byId("login-error").textContent = "";
  const ended = ask("/api/logout", {}); // takes the session along before it is forgotten
  forget();
  try {
    await ended;
  } catch (error) {
    if (error.status !== 401)
      byId("login-error").textContent = "This page is signed out, but Studio did not confirm it. Stop Studio in its terminal to end the session.";
  }
}

function show() {
  byId("login").hidden = session !== "";
  byId("inbox").hidden = session === "" || view !== "changes";
  byId("rules").hidden = session === "" || view !== "rules";
  byId("views").hidden = session === "";
  byId("tab-changes").setAttribute("aria-pressed", String(view === "changes"));
  byId("tab-rules").setAttribute("aria-pressed", String(view === "rules"));
  byId("leave").hidden = session === "";
  byId("mode").hidden = !readOnly || session === "";
}

function setView(next) {
  view = next === "rules" ? "rules" : "changes";
  if (view === "rules" && !byId("rules-app").value && latest) {
    const sess = latest.changes.find((c) => c.kind === "session" && c.title.startsWith("shadow of "));
    if (sess) byId("rules-app").value = sess.title.slice("shadow of ".length).split(" (")[0];
  }
  show();
}

async function signIn() {
  byId("login-error").textContent = "";
  try {
    const answer = await ask("/api/login", { code: byId("code").value });
    session = answer.session;
    readOnly = answer.read_only;
    sessionStorage.setItem(KEY, session);
    sessionStorage.setItem(KEY + "-read-only", String(readOnly));
    byId("code").value = "";
    show();
    await refresh();
  } catch (error) {
    byId("login-error").textContent = error.message;
  }
}

const tone = (change) =>
  change.waits ? "chip wait" : change.status === "failed" ? "chip bad" : change.status === "done" ? "chip ok" : "chip";

function item(change) {
  return el(
    "li",
    {},
    el(
      "button",
      { class: "item", "aria-current": String(change.id === selected), click: () => open(change.id) },
      el("span", { text: change.title }),
      el("small", { text: change.status + (change.agent ? ", by " + change.agent : "") + ", " + when(change.created_at) }),
    ),
  );
}

function when(stamp) {
  const time = new Date(stamp);
  return Number.isNaN(time.getTime()) ? String(stamp || "") : time.toLocaleString();
}

function renderList(list) {
  latest = list;
  const waiting = list.changes.filter((c) => c.waits);
  const rest = list.changes.filter((c) => !c.waits);
  byId("waiting").replaceChildren(...(waiting.length ? waiting.map(item) : [el("li", { class: "none", text: "Nothing" })]));
  byId("recent").replaceChildren(...(rest.length ? rest.map(item) : [el("li", { class: "none", text: "Nothing yet" })]));
  byId("summary").textContent =
    (list.waiting === 1 ? "1 change waits" : list.waiting + " changes wait") + (list.truncated ? "; more wait than are listed" : "");
}

async function refresh() {
  if (!session || busy) return;
  try {
    const list = await ask("/api/changes");
    if (!session) return; // signed out meanwhile
    renderList(list);
    const current = list.changes.find((c) => c.id === selected);
    if (!selected && list.changes.length) await open(list.changes[0].id);
    // A form that somebody fills in is not replaced under their hands.
    else if (current && version(current) !== shown && !byId("detail").querySelector(".confirm")) await open(selected);
    if (!list.changes.length) byId("detail").replaceChildren(el("p", { class: "reason", text: "No agent has sent anything yet." }));
  } catch (error) {
    if (session) byId("summary").textContent = error.message + " What you see may be old.";
  }
}

const version = (change) => [change.id, change.state, change.status, change.updated_at].join(" ");

async function open(id) {
  selected = id;
  if (latest) renderList(latest); // marks the open one
  try {
    const detail = await ask("/api/changes/" + encodeURIComponent(id));
    if (selected !== id) return;
    shown = version(detail.change);
    render(detail);
  } catch (error) {
    if (selected === id) byId("detail").replaceChildren(el("p", { class: "error", text: error.message }));
  }
}

function facts(rows) {
  const list = el("dl");
  for (const [name, value] of rows) {
    if (value === undefined || value === null || value === "") continue;
    list.append(el("dt", { text: name }), el("dd", { text: value }));
  }
  return list;
}

function section(title, ...children) {
  const content = children.filter((child) => child);
  return content.length ? [el("h3", { text: title }), ...content] : [];
}

function bullets(lines, bad) {
  if (!lines || !lines.length) return null;
  return el("ul", { class: bad ? "plain bad" : "plain" }, ...lines.map((text) => el("li", { text })));
}

function parse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return {};
  }
}

function render(detail) {
  const change = detail.change;
  const parts = [
    el("h2", { text: change.title }),
    el("div", { class: "row" }, el("span", { class: tone(change), text: change.status })),
    el("p", { class: "known", text: "Known: " + change.promise + "." }),
    change.reason ? el("p", { class: "reason", text: change.reason }) : null,
    decisions(detail),
    ...section(
      "About",
      facts([
        ["ID", change.id],
        ["Agent", change.agent],
        ["Tenant", change.tenant],
        ["State", change.state],
        ["Created", when(change.created_at)],
        ["Updated", when(change.updated_at)],
      ]),
    ),
    ...(detail.run ? run(detail) : []),
    ...(detail.session ? shadow(detail.session) : []),
    ...(detail.transaction ? transaction(detail.transaction) : []),
    ...history(detail.events || (detail.session && detail.session.events)),
    el("details", {}, el("summary", { text: "Whole record" }), el("pre", { text: JSON.stringify(detail, null, 2) })),
  ];
  byId("detail").replaceChildren(...parts.filter((part) => part));
}

function run(detail) {
  const inputs = detail.run.Inputs || {};
  const gate = parse(detail.run.SemanticSnapshot);
  const labels = new Set();
  for (const event of detail.events || []) {
    const found = event.details && event.details.taint_labels;
    for (const label of Array.isArray(found) ? found : String(found || "").split(",")) if (label.trim()) labels.add(label.trim());
  }
  return [
    ...section("What it sends", el("pre", { text: inputs._http_body || inputs.arguments || "(no body)" })),
    ...section("Answer of the target", detail.run.TargetOutput ? el("pre", { text: detail.run.TargetOutput }) : null),
    ...section(
      "Checked at the gate",
      facts([
        ["Policy", gate.policy_rev],
        ["Tool manifest", gate.tool_schema_hash || "not an MCP tool, or not pinned"],
        ["Data labels", [...labels].join(", ") || "none recorded"],
      ]),
    ),
    ...section(
      "Evidence",
      el(
        "div",
        { class: "row" },
        el("button", { text: "Show signed record", click: () => evidence(detail.change.id, "proof") }),
        el("button", { text: "Show receipt", click: () => evidence(detail.change.id, "receipt") }),
      ),
      el("pre", { id: "evidence", hidden: "" }),
      el("p", { class: "reason", text: "This page shows evidence and does not verify it. Export and check a witness offline: seigo witness export --run " + detail.change.id }),
    ),
  ];
}

async function evidence(id, kind) {
  const box = byId("evidence");
  box.hidden = false;
  try {
    box.textContent = JSON.stringify(await ask("/api/changes/" + encodeURIComponent(id) + "/" + kind), null, 2);
  } catch (error) {
    box.textContent = error.message;
  }
}

function shadow(s) {
  const report = s.last_verification;
  const parts = [];
  if (s.changes && s.changes.length)
    parts.push(...section("Database change", ...s.changes.map((c) => el("pre", { text: "-- " + c.name + "\n" + c.sql }))));
  if (s.api_intents && s.api_intents.length)
    parts.push(
      ...section("Calls it will make", ...s.api_intents.map((c) => el("pre", { text: c.method + " " + c.target + c.path + "\n" + (c.body || "") }))),
    );
  if (s.branch || s.candidate_sha)
    parts.push(...section("Code", facts([["Branch", s.branch], ["Candidate", s.candidate_sha], ["Based on", s.base_sha], ["Target", s.target_ref]])));
  if (report) {
    parts.push(...section("Verification", el("p", { text: (report.passed ? "Passed" : "Failed") + " at " + when(report.at) }), bullets(report.failures, true)));
    if (report.database) parts.push(...section("Difference in the database", ...database(report.database)));
    if (report.database_copy) parts.push(...section("Copy of the database", el("p", { text: copied(report.database_copy) })));
    if (report.migration_telemetry) parts.push(...section("Locks and rewrites", ...telemetry(report.migration_telemetry)));
    if (report.replay)
      parts.push(
        ...section(
          "Recorded traffic",
          el("p", { text: report.replay.passed + " of " + report.replay.total + " requests get the same answer." }),
          bullets((report.replay.regressions || []).map((r) => r.request + ": " + (r.diffs || []).join("; ")), true),
        ),
      );
    if (report.verify_output) parts.push(...section("Output of the checks", el("pre", { text: report.verify_output })));
  }
  if (s.witness)
    parts.push(
      ...section(
        "Witness",
        facts([["Issued", when(s.witness.issued_at)], ["Policy", s.witness.policy_rev], ["Changes", s.witness.changes_digest], ["Replay", s.witness.replay_digest], ["Key", s.witness.key_id]]),
      ),
    );
  if (s.receipt)
    parts.push(...section("Receipt", facts([["Steward", s.receipt.steward], ["Promoted", when(s.receipt.promoted_at)], ["Complete", String(s.receipt.complete)], ["Key", s.receipt.key_id]])));
  return parts;
}

function database(diff) {
  const tables = Object.entries(diff.tables || {});
  return [
    bullets((diff.destructive || []).map((x) => "destructive: " + x), true),
    // An altered table is in both lists.
    bullets([...(diff.schema_removed || []).map((x) => "before: " + x), ...(diff.schema_added || []).map((x) => "after: " + x)]),
    tables.length
      ? el(
          "table",
          {},
          el("tr", {}, ...["Changed table", "Rows before", "Rows after"].map((text) => el("th", { text }))),
          ...tables.map(([name, t]) => el("tr", {}, el("td", { text: name }), el("td", { text: t.rows_before }), el("td", { text: t.rows_after }))),
        )
      : null,
  ];
}

// telemetry shows what PostgreSQL did for the migration. It decides nothing.
function telemetry(seen) {
  const lists = [
    ["Strongest lock on something that exists", seen.strongest_lock ? [seen.strongest_lock] : []],
    ["Locks", (seen.locks || []).filter((l) => !l.new).map((l) => l.mode + " on " + l.kind + " " + l.relation)],
    ["Written anew", (seen.rewrites || []).map((r) => r.kind + " " + r.relation)],
    ["Rows", (seen.rows || []).map((r) => r.relation + ": " + r.inserted + " inserted, " + r.updated + " updated, " + r.deleted + " deleted")],
    ["Not observed", seen.not_observed || []],
  ].filter(([, lines]) => lines.length);
  return [
    el("p", { text: "Seen on the copy, in " + (seen.duration_ms || 0) + " ms. It informs you and decides nothing." }),
    ...lists.flatMap(([title, lines]) => [el("p", { text: title + ":" }), bullets(lines)]),
    seen.omitted ? el("p", { text: seen.omitted + " more entries are not listed." }) : null,
  ];
}

function copied(copy) {
  if (!copy.made) return "Skipped: " + copy.skipped + ".";
  const base = copy.base || {};
  return "Made with " + base.provider + (base.source ? " from " + base.source : "") + ".";
}

function transaction(saga) {
  const steps = (saga.step_order || Object.keys(saga.steps || {})).map((id) => (saga.steps || {})[id]).filter((step) => step);
  const formatStep = (s) => {
    const bits = [s.id + ": " + s.state];
    if (String(s.effect || "").toLowerCase() === "pivot") bits.push("[irreversible pivot]");
    if (s.run_id) bits.push("run " + s.run_id);
    if (s.compensate_action) bits.push("inverse " + s.compensate_action);
    if (s.error_summary) bits.push("error: " + s.error_summary);
    return bits.join(" | ");
  };
  return section("Steps", bullets(steps.map(formatStep)));
}

function history(events) {
  if (!events || !events.length) return [];
  return section(
    "Signed history",
    el(
      "table",
      {},
      ...events.map((e) =>
        el("tr", {}, el("td", { text: when(e.timestamp_utc) }), el("td", { text: e.event_type }), el("td", { text: e.summary + (e.actor ? " (" + e.actor + ")" : "") })),
      ),
    ),
  );
}

// What each decision does, in words, before it is made.
const ACTIONS = {
  approve: { label: "Approve", style: "primary", means: "Seigo sends this call now, once." },
  deny: { label: "Deny", style: "danger", means: "Nothing is sent. This is final: the same call stays refused.", reason: "Reason (optional)" },
  probe: { label: "Look it up", style: "primary", means: "Seigo asks the target whether the call took effect. It does not send it again." },
  reconcile: { label: "Settle by hand", means: "You say what happened. Check the target first.", reason: "How do you know?", outcome: true },
  verify: { label: "Verify", style: "primary", means: "Seigo runs the checks on fresh copies. Production is not touched." },
  promote: { label: "Promote", style: "primary", means: "Seigo applies exactly what was verified to production." },
  discard: { label: "Discard", style: "danger", means: "The copies are removed. Production is not touched." },
};

function decisions(detail) {
  const actions = (detail.change.actions || []).filter((a) => ACTIONS[a]);
  if (!actions.length) return null;
  if (readOnly) return el("p", { class: "reason", text: "This Studio is read-only." });
  const box = el("section", { class: "decide" });
  const choose = () =>
    box.replaceChildren(
      el("div", { class: "row" }, ...actions.map((a) => el("button", { text: ACTIONS[a].label, class: ACTIONS[a].style, click: () => confirm(a) }))),
    );
  const confirm = (action) => {
    const about = ACTIONS[action];
    const reason = about.reason ? el("input", { "aria-label": about.reason, placeholder: about.reason, maxlength: "500" }) : null;
    const outcome = about.outcome
      ? el("select", { "aria-label": "Outcome" }, ...["succeeded", "failed", "rolled_back"].map((value) => el("option", { value, text: value })))
      : null;
    const error = el("p", { class: "error", role: "alert" });
    const yes = el("button", {
      text: about.label,
      class: about.style || "primary",
      click: async () => {
        const body = {};
        if (reason) body.reason = reason.value;
        if (outcome) body.disposition = outcome.value;
        if (action === "promote") body.seen = (detail.session.witness || {}).signature || "";
        yes.disabled = busy = true;
        error.textContent = "";
        try {
          await ask("/api/changes/" + encodeURIComponent(detail.change.id) + "/" + action, body);
          busy = false;
          await open(detail.change.id);
          await refresh();
        } catch (problem) {
          error.textContent = problem.message;
        } finally {
          yes.disabled = busy = false;
        }
      },
    });
    box.replaceChildren(
      el("div", { class: "confirm" }, el("p", { text: about.means }), el("div", { class: "row" }, outcome, reason, yes, el("button", { text: "Back", click: () => open(detail.change.id) })), error),
    );
  };
  choose();
  return box;
}

function formatRate(value) {
  if (value === null || value === undefined) return "n/a (no promotions yet)";
  return Number(value).toFixed(1);
}

async function loadRules(appName) {
  const app = String(appName !== undefined ? appName : byId("rules-app").value || "").trim();
  byId("rules-error").textContent = "";
  if (!app) {
    byId("rules-error").textContent = "Enter an app name.";
    return;
  }
  byId("rules-app").value = app;
  rulesApp = app;
  pendingRuleAction = null;
  try {
    const [summary, list] = await Promise.all([
      ask("/api/rules/apps/" + encodeURIComponent(app) + "/summary"),
      ask("/api/rules/apps/" + encodeURIComponent(app)),
    ]);
    if (rulesApp !== app) return;
    rulesData = { summary, rules: list.rules || [] };
    renderRules();
  } catch (error) {
    if (rulesApp === app) {
      byId("rules-error").textContent = error.message;
      byId("rules-summary").replaceChildren();
      byId("rules-list").replaceChildren();
    }
  }
}

async function setRuleMode(ruleID, mode, errorEl) {
  errorEl.textContent = "";
  try {
    await ask("/api/rules/" + encodeURIComponent(ruleID) + "/mode", { mode });
    pendingRuleAction = null;
    await loadRules(rulesApp);
  } catch (error) {
    errorEl.textContent = error.message;
  }
}

async function loadRuleCatches(ruleID, errorEl) {
  errorEl.textContent = "";
  try {
    const data = await ask("/api/rules/" + encodeURIComponent(ruleID) + "/catches");
    catchesByRule.set(ruleID, data);
    renderRules();
  } catch (error) {
    errorEl.textContent = error.message;
  }
}

async function markFalseReject(ruleID, catchID, errorEl) {
  errorEl.textContent = "";
  try {
    await ask("/api/rules/" + encodeURIComponent(ruleID) + "/false-rejects", { catch_id: catchID });
    pendingRuleAction = null;
    const data = await ask("/api/rules/" + encodeURIComponent(ruleID) + "/catches");
    catchesByRule.set(ruleID, data);
    await loadRules(rulesApp);
  } catch (error) {
    errorEl.textContent = error.message;
  }
}

function renderRuleConfirm(ruleID, errorEl) {
  if (!pendingRuleAction || pendingRuleAction.ruleID !== ruleID) return null;
  if (pendingRuleAction.kind === "mode") {
    const targetMode = pendingRuleAction.mode;
    return el(
      "div",
      { class: "decide confirm" },
      el("p", { text: "Observe mode stops this rule from blocking live traffic. Matches will only be recorded." }),
      el(
        "div",
        { class: "row" },
        el("button", { text: "Confirm switch to observe", class: "danger", click: () => setRuleMode(ruleID, targetMode, errorEl) }),
        el("button", { text: "Cancel", click: () => { pendingRuleAction = null; renderRules(); } }),
      ),
    );
  }
  if (pendingRuleAction.kind === "false-reject") {
    const catchID = pendingRuleAction.catchID;
    return el(
      "div",
      { class: "decide confirm" },
      el("p", { text: "Mark catch " + catchID + " as a false reject? This cannot be undone." }),
      el(
        "div",
        { class: "row" },
        el("button", { text: "Confirm false reject", class: "danger", click: () => markFalseReject(ruleID, catchID, errorEl) }),
        el("button", { text: "Cancel", click: () => { pendingRuleAction = null; renderRules(); } }),
      ),
    );
  }
  return null;
}

function renderRuleCatches(ruleID, errorEl) {
  const data = catchesByRule.get(ruleID);
  if (!data) return null;
  const rows = data.catches || [];
  if (!rows.length) return el("p", { class: "reason rule-catches", text: "No catches recorded for this rule." });
  return el(
    "div",
    { class: "rule-catches" },
    el(
      "table",
      {},
      el("tr", {}, ...["Catch", "Mode", "Surface", "Principal", "Caught", "False reject"].map((text) => el("th", { text }))),
      ...rows.map((c) =>
        el(
          "tr",
          {},
          el("td", { text: c.id }),
          el("td", { text: c.mode }),
          el("td", { text: c.surface }),
          el("td", { text: c.principal || "" }),
          el("td", { text: when(c.caught_at) }),
          el(
            "td",
            {},
            c.false_reject_by
              ? el("span", { text: "marked by " + c.false_reject_by })
              : readOnly
                ? el("span", { text: "read-only" })
                : el("button", {
                    text: "Mark false reject",
                    click: () => {
                      pendingRuleAction = { kind: "false-reject", ruleID, catchID: c.id };
                      renderRules();
                    },
                  }),
          ),
        ),
      ),
    ),
  );
}

function renderRules() {
  if (!rulesData) return;
  const s = rulesData.summary;
  const summaryParts = [
    el("h2", { text: "Rule efficacy for " + (s.app || rulesApp) }),
    facts([
      ["Interventions per 100 promotions", formatRate(s.interventions_per_100_promotions)],
      ["Interventions", s.interventions],
      ["Promotions", s.promotions],
      ["Active rules", (s.rules_enforcing || 0) + " enforcing, " + (s.rules_observing || 0) + " observing (" + (s.rules_retired || 0) + " retired)"],
      ["Catches", (s.catch_count || 0) + " total (" + (s.blocked || 0) + " blocked, " + (s.observed || 0) + " observed)"],
      ["False rejects", s.false_reject_count || 0],
      s.catches_not_counted ? ["Catches not counted", s.catches_not_counted] : ["", ""],
    ]),
  ];
  if (s.months && s.months.length) {
    summaryParts.push(
      ...section(
        "By month",
        el(
          "table",
          {},
          el("tr", {}, ...["Month", "Interventions", "Promotions", "Per 100 promotions"].map((text) => el("th", { text }))),
          ...s.months.map((m) =>
            el("tr", {}, el("td", { text: m.month }), el("td", { text: m.interventions }), el("td", { text: m.promotions }), el("td", { text: formatRate(m.interventions_per_100_promotions) })),
          ),
        ),
      ),
    );
  }
  byId("rules-summary").replaceChildren(...summaryParts);

  const active = rulesData.rules.filter((r) => !r.retired_at);
  const retired = rulesData.rules.filter((r) => r.retired_at);
  const card = (r) => {
    const mode = r.retired_at ? "retired" : r.mode === "observe" ? "observe" : "enforce";
    const stats = r.stats || {};
    const errorEl = el("p", { class: "error", role: "alert" });
    const controls = [el("button", { text: "Show catches", click: () => loadRuleCatches(r.id, errorEl) })];
    if (!r.retired_at && !readOnly) {
      const nextMode = mode === "observe" ? "enforce" : "observe";
      controls.unshift(
        el("button", {
          text: nextMode === "observe" ? "Switch to observe" : "Switch to enforce",
          class: nextMode === "enforce" ? "primary" : "",
          click: () => {
            if (nextMode === "observe") {
              pendingRuleAction = { kind: "mode", ruleID: r.id, mode: "observe" };
              renderRules();
            } else {
              setRuleMode(r.id, nextMode, errorEl);
            }
          },
        }),
      );
    }
    return el(
      "div",
      { class: "rule-card" },
      el("h4", { text: r.id + " (" + r.kind + ")" }),
      el("div", { class: "row" }, el("span", { class: mode === "enforce" ? "chip ok" : mode === "observe" ? "chip wait" : "chip", text: mode })),
      facts([
        ["Reason", r.reason_code],
        ["Steward", r.steward],
        ["Created", when(r.created_at)],
        ["Catches", (stats.catch_count || 0) + " (" + (stats.blocked || 0) + " blocked, " + (stats.observed || 0) + " observed, " + (stats.false_reject_count || 0) + " false rejects)"],
      ]),
      el("div", { class: "row" }, ...controls),
      renderRuleConfirm(r.id, errorEl),
      errorEl,
      renderRuleCatches(r.id, errorEl),
    );
  };
  const listParts = [
    ...section("Active rules", active.length ? el("div", {}, ...active.map(card)) : el("p", { class: "reason", text: "No active rules for this app." })),
    ...(retired.length ? section("Retired rules", el("div", {}, ...retired.map(card))) : []),
  ];
  byId("rules-list").replaceChildren(...listParts);
}

byId("enter").addEventListener("click", signIn);
byId("leave").addEventListener("click", signOut);
byId("tab-changes").addEventListener("click", () => setView("changes"));
byId("tab-rules").addEventListener("click", () => setView("rules"));
byId("rules-load").addEventListener("click", () => loadRules());
byId("rules-app").addEventListener("keydown", (event) => {
  if (event.key === "Enter") loadRules();
});
byId("code").addEventListener("keydown", (event) => {
  if (event.key === "Enter") signIn();
});
show();
refresh();
setInterval(() => {
  if (!document.hidden) refresh();
}, 3000);
