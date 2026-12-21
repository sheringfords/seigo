"use strict";
const byId = (id) => document.getElementById(id),
  ns = "http://www.w3.org/2000/svg";
const message = (id, text, error = false) => {
  byId(id).textContent = text;
  byId(id).classList.toggle("error", error);
};
async function read(path) {
  const response = await fetch(path, {
    cache: "no-store",
    credentials: "same-origin",
  });
  if (!response.ok)
    throw new Error(
      "Read unavailable (HTTP " +
        response.status +
        "). Check the server and operator token.",
    );
  return response.json();
}
function records(data, ...keys) {
  if (Array.isArray(data)) return data;
  for (const key of keys) {
    if (data && Array.isArray(data[key])) return data[key];
  }
  return [];
}
let selected = "",
  detailGeneration = 0;
async function detail(id) {
  selected = id;
  const generation = ++detailGeneration;
  message("detail", "Loading run…");
  try {
    const data = await read("/api/run?id=" + encodeURIComponent(id));
    if (generation === detailGeneration)
      message("detail", JSON.stringify(data, null, 2));
  } catch (error) {
    if (generation === detailGeneration) message("detail", error.message, true);
  }
}
function node(name, attrs, text) {
  const el = document.createElementNS(ns, name);
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
  if (text !== undefined) el.textContent = text;
  return el;
}
function topology(runs) {
  const svg = byId("topology");
  svg.replaceChildren();
  const shown = runs.slice(0, 20);
  const rows = Math.max(1, Math.ceil(shown.length / 5));
  svg.setAttribute("viewBox", "0 0 1000 " + rows * 90);
  const positions = new Map(
    shown.map((r, i) => [
      r.ID,
      { x: (i % 5) * 200 + 4, y: Math.floor(i / 5) * 90 + 8 },
    ]),
  );
  for (const r of shown) {
    const pos = positions.get(r.ID),
      parent =
        r.Inputs && (r.Inputs._seigo_parent_run_id || r.Inputs.parent_run_id),
      from = positions.get(parent);
    if (from)
      svg.append(
        node("path", {
          d:
            "M" +
            (from.x + 90) +
            " " +
            (from.y + 52) +
            " L" +
            (pos.x + 90) +
            " " +
            pos.y,
        }),
      );
  }
  for (const r of shown) {
    const p = positions.get(r.ID);
    svg.append(node("rect", { x: p.x, y: p.y, width: 185, height: 58, rx: 6 }));
    svg.append(
      node("text", { x: p.x + 10, y: p.y + 23 }, String(r.ID).slice(0, 20)),
    );
    svg.append(node("text", { x: p.x + 10, y: p.y + 43 }, r.State));
  }
  if (!shown.length)
    svg.append(node("text", { x: 10, y: 40 }, "No observed runs"));
}
async function refreshRuns() {
  try {
    const data = await read("/api/runs");
    const runs = records(data, "runs");
    byId("runs").replaceChildren();
    for (const r of runs) {
      const tr = document.createElement("tr"),
        td = document.createElement("td"),
        button = document.createElement("button");
      button.textContent = r.ID;
      button.addEventListener("click", () => detail(r.ID));
      td.append(button);
      tr.append(td);
      for (const value of [r.ActionName, r.State]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        tr.append(cell);
      }
      byId("runs").append(tr);
    }
    byId("count").textContent = runs.length;
    byId("active").textContent = runs.filter(
      (r) => r.State === "DISPATCHED",
    ).length;
    byId("uncertain").textContent = runs.filter(
      (r) => r.State === "UNCERTAIN",
    ).length;
    byId("circuit").textContent =
      data.circuit_open === true
        ? "OPEN"
        : data.circuit_open === false
          ? "CLOSED"
          : "UNKNOWN";
    topology(runs);
    message("status", "Snapshot refreshed " + new Date().toLocaleTimeString());
  } catch (error) {
    message(
      "status",
      error.message + " Displayed snapshot may be stale.",
      true,
    );
  }
}
async function refreshSagas() {
  try {
    const data = await read("/api/tx");
    const sagas = records(data, "sagas", "transactions");
    byId("sagas").replaceChildren();
    for (const s of sagas) {
      const card = document.createElement("div");
      card.className = "saga";
      const label = document.createElement("div");
      label.textContent = s.tx_id + " · " + s.state;
      card.append(label);
      for (const id of s.step_order || Object.keys(s.steps || {})) {
        const step = s.steps && s.steps[id];
        if (!step) continue;
        const el = document.createElement("div");
        el.className = "step";
        el.textContent =
          id +
          " → " +
          step.state +
          (step.commit_seq ? " / #" + step.commit_seq : "");
        if (step.run_id) {
          const button = document.createElement("button");
          button.textContent = " · inspect run";
          button.addEventListener("click", () => detail(step.run_id));
          el.append(button);
        }
        card.append(el);
      }
      byId("sagas").append(card);
    }
    message(
      "saga-status",
      sagas.length ? "Persisted saga state" : "No sagas reported",
    );
  } catch (error) {
    message(
      "saga-status",
      error.message + " Displayed ledger may be stale.",
      true,
    );
  }
}
let refreshing = false;
async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    await Promise.all([refreshRuns(), refreshSagas()]);
  } finally {
    refreshing = false;
  }
}
const stream = new EventSource("/api/events");
let connected = false;
stream.onopen = () => {
  message(
    "stream-status",
    connected
      ? "Reconnected · events during the gap may be missing"
      : "Connected · live events only",
  );
  connected = true;
};
stream.onmessage = (event) => {
  const line = document.createElement("div");
  line.className = "event";
  try {
    const parsed = JSON.parse(event.data);
    line.textContent = JSON.stringify(parsed, null, 2);
  } catch {
    line.textContent = event.data.slice(0, 16000);
  }
  byId("events").prepend(line);
  while (byId("events").children.length > 200)
    byId("events").lastChild.remove();
  refresh();
  if (selected) detail(selected);
};
stream.onerror = () =>
  message(
    "stream-status",
    "Stream disconnected or unavailable; reconnecting. Events may be missing.",
    true,
  );
refresh();
const timer = setInterval(refresh, 5000);
window.addEventListener("pagehide", () => {
  stream.close();
  clearInterval(timer);
});
