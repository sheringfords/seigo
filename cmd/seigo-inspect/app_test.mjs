// Execute the shipped dashboard against both serve response envelopes and arrays.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

class Element {
  children = [];
  textContent = "";
  classList = { toggle() {} };
  setAttribute() {}
  addEventListener() {}
  append(...elements) {
    this.children.push(...elements);
  }
  prepend(element) {
    this.children.unshift(element);
  }
  replaceChildren(...elements) {
    this.children = [...elements];
  }
}
const payload = "<img src=x onerror=alert(1)>";
const runs = [
  { ID: "run-1", ActionName: payload, State: "UNCERTAIN", Inputs: {} },
];
const sagas = [
  {
    tx_id: payload,
    state: "ACTIVE",
    step_order: ["write"],
    steps: { write: { state: "COMMITTED", run_id: "run-1" } },
  },
];
for (const [runResponse, txResponse] of [
  [{ runs }, { sagas }],
  [{ runs }, { transactions: sagas }],
  [runs, sagas],
]) {
  const elements = new Map();
  const document = {
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, new Element());
      return elements.get(id);
    },
    createElement() {
      return new Element();
    },
    createElementNS() {
      return new Element();
    },
  };
  const context = vm.createContext({
    document,
    fetch: async (path, opts) => {
      assert.equal(opts.credentials, "same-origin");
      return {
        ok: true,
        json: async () => (path === "/api/runs" ? runResponse : txResponse),
      };
    },
    EventSource: class {},
    window: { addEventListener() {} },
    setInterval() {},
    clearInterval() {},
  });
  vm.runInContext(
    fs.readFileSync(new URL("./app.js", import.meta.url), "utf8"),
    context,
  );
  await vm.runInContext("refreshRuns()", context);
  await vm.runInContext("refreshSagas()", context);
  assert.equal(elements.get("runs").children.length, 1);
  assert.equal(
    elements.get("runs").children[0].children[1].textContent,
    payload,
  );
  assert.equal(elements.get("count").textContent, 1);
  assert.equal(elements.get("uncertain").textContent, 1);
  assert.equal(elements.get("sagas").children.length, 1);
  assert.equal(
    elements.get("sagas").children[0].children[0].textContent,
    payload + " · ACTIVE",
  );
  assert.equal(elements.get("sagas").children[0].children.length, 2);
}
console.log(
  "PASS inspector dashboard: wrapped runs/sagas, transactions, bare arrays, literal hostile data",
);

// Studio is the page that decides. Its own tests run here too, so that this one
// command covers both.
await import("../../internal/studio/app_test.mjs");
