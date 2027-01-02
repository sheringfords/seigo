// Four core fault scenarios for the External-Effect Fault Lab (#21):
//   1. crash-before-dispatch
//   2. lost-reply-after-commit
//   3. kill-after-response-before-save
//   4. stale-lease-concurrent-retry
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { classifyOutcome } from "./oracle.mjs";

const WORKER_PATH = fileURLToPath(new URL("./worker.mjs", import.meta.url));

export const TARGETS = [
  "naive-retry",
  "naive-db-check",
  "seigo-once-truthful",
  "seigo-once-blind",
  "seigo-once-delayed",
];

export const SCENARIOS = [
  "crash-before-dispatch",
  "lost-reply-after-commit",
  "kill-after-response-before-save",
  "stale-lease-concurrent-retry",
];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Spawns one real OS worker process and optionally delivers SIGKILL at a checkpoint.
 */
function runWorker(config, { killAtCheckpoint = null, timeoutMs = 8000 } = {}) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const child = spawn(process.execPath, [WORKER_PATH], {
      env: { ...process.env, FAULT_LAB_WORKER_CONFIG: JSON.stringify(config) },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let buf = "";
    let stderr = "";
    let result = null;
    let killedAt = null;
    let settled = false;

    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ...value, durationMs: Date.now() - startedAt, stderr: stderr.trim() });
    };

    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // already exited
      }
      finish({ state: "timeout", killedAt });
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const lines = buf.split("\n");
      buf = lines.pop() ?? "";
      for (const line of lines) {
        if (line.startsWith("CHECKPOINT:")) {
          const cp = JSON.parse(line.slice("CHECKPOINT:".length));
          if (killAtCheckpoint && cp.checkpoint === killAtCheckpoint) {
            killedAt = cp.checkpoint;
            child.kill("SIGKILL");
          }
        } else if (line.startsWith("RESULT:")) {
          result = JSON.parse(line.slice("RESULT:".length));
        }
      }
    });

    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });

    child.on("close", (code, signal) => {
      if (killedAt) {
        finish({ state: "killed", signal: signal ?? "SIGKILL", killedAt });
        return;
      }
      if (result) {
        finish(result);
        return;
      }
      finish({
        state: "harness-error",
        error: `exit code=${code} signal=${signal}`,
        message: stderr.trim() || "worker exited without RESULT",
      });
    });
  });
}

function probeRuleFor(target) {
  if (target === "seigo-once-blind") return { probeMode: "blind" };
  if (target === "seigo-once-delayed") return { probeMode: "delayed", visibleAfterMs: 1200 };
  return { probeMode: "truthful" };
}

/**
 * Executes one (target, scenario) trial against the independent external ledger
 * and PostgreSQL database, returning a sanitized reproducible record.
 */
export async function runTrial({ target, scenario, dsn, ledger }) {
  const intentKey = `lab-${target}-${scenario}-${randomUUID().slice(0, 8)}`;
  const table = target === "naive-db-check" ? "fault_lab_naive" : "fault_lab_seigo";
  const leaseMs = 300;
  const history = [];
  const t0 = Date.now();
  const log = (actor, event, detail = {}) => {
    history.push({ tMs: Date.now() - t0, actor, event, ...detail });
  };

  const baseProbe = probeRuleFor(target);

  if (scenario === "crash-before-dispatch") {
    ledger.setRule(intentKey, { ...baseProbe });
    log("harness", "spawn", { workerId: "w1", fault: "SIGKILL@before-send" });
    const w1 = await runWorker(
      { target, dsn, ledgerUrl: ledger.baseUrl, intentKey, table, leaseMs, pauseAt: "before-send", workerId: "w1" },
      { killAtCheckpoint: "before-send" },
    );
    log("w1", w1.state, { signal: w1.signal ?? null });

    await sleep(leaseMs + 120);
    log("harness", "spawn-retry", { workerId: "w2" });
    const w2 = await runWorker({
      target, dsn, ledgerUrl: ledger.baseUrl, intentKey, table, leaseMs, workerId: "w2",
    });
    log("w2", w2.state, { error: w2.error ?? null });

    const externalWrites = ledger.entriesFor(intentKey).length;
    const verdict = classifyOutcome({
      externalWrites,
      callerState: w2.state,
      harnessError: w2.state === "harness-error" ? w2.message : null,
    });
    return { target, scenario, intentKey, externalWrites, callerState: w2.state, ...verdict, history };
  }

  if (scenario === "lost-reply-after-commit") {
    ledger.setRule(intentKey, { ...baseProbe, dropReplyOnAttempt: 1 });
    log("harness", "spawn", { workerId: "w1", fault: "tcp-drop-after-commit" });
    const w1 = await runWorker({
      target, dsn, ledgerUrl: ledger.baseUrl, intentKey, table, leaseMs, workerId: "w1",
    });
    log("w1", w1.state, { error: w1.error ?? null });

    log("harness", "spawn-retry", { workerId: "w2" });
    const w2 = await runWorker({
      target, dsn, ledgerUrl: ledger.baseUrl, intentKey, table, leaseMs, workerId: "w2",
    });
    log("w2", w2.state, { error: w2.error ?? null });

    const externalWrites = ledger.entriesFor(intentKey).length;
    const verdict = classifyOutcome({
      externalWrites,
      callerState: w2.state,
      harnessError: w2.state === "harness-error" ? w2.message : null,
    });
    return { target, scenario, intentKey, externalWrites, callerState: w2.state, ...verdict, history };
  }

  if (scenario === "kill-after-response-before-save") {
    ledger.setRule(intentKey, { ...baseProbe });
    log("harness", "spawn", { workerId: "w1", fault: "SIGKILL@after-response-before-save" });
    const w1 = await runWorker(
      { target, dsn, ledgerUrl: ledger.baseUrl, intentKey, table, leaseMs, pauseAt: "after-response-before-save", workerId: "w1" },
      { killAtCheckpoint: "after-response-before-save" },
    );
    log("w1", w1.state, { signal: w1.signal ?? null });

    await sleep(leaseMs + 120);
    log("harness", "spawn-retry", { workerId: "w2" });
    const w2 = await runWorker({
      target, dsn, ledgerUrl: ledger.baseUrl, intentKey, table, leaseMs, workerId: "w2",
    });
    log("w2", w2.state, { error: w2.error ?? null });

    const externalWrites = ledger.entriesFor(intentKey).length;
    const verdict = classifyOutcome({
      externalWrites,
      callerState: w2.state,
      harnessError: w2.state === "harness-error" ? w2.message : null,
    });
    return { target, scenario, intentKey, externalWrites, callerState: w2.state, ...verdict, history };
  }

  if (scenario === "stale-lease-concurrent-retry") {
    // Worker 1's HTTP request takes longer than leaseMs so Worker 2 runs concurrently
    // after lease expiry while Worker 1 is still in flight.
    ledger.setRule(intentKey, { ...baseProbe, responseDelayMs: leaseMs + 250 });
    log("harness", "spawn-slow", { workerId: "w1", responseDelayMs: leaseMs + 250 });
    const p1 = runWorker({
      target, dsn, ledgerUrl: ledger.baseUrl, intentKey, table, leaseMs, workerId: "w1",
    });

    await sleep(leaseMs + 100);
    log("harness", "spawn-concurrent-takeover", { workerId: "w2" });
    const p2 = runWorker({
      target, dsn, ledgerUrl: ledger.baseUrl, intentKey, table, leaseMs, workerId: "w2",
    });

    const [w1, w2] = await Promise.all([p1, p2]);
    log("w1", w1.state, { error: w1.error ?? null });
    log("w2", w2.state, { error: w2.error ?? null });

    const externalWrites = ledger.entriesFor(intentKey).length;
    // If either worker hit a harness error, surface it; otherwise succeeded if either settled succeeded.
    const callerState =
      w1.state === "harness-error" || w2.state === "harness-error"
        ? "harness-error"
        : w1.state === "succeeded" || w2.state === "succeeded"
          ? "succeeded"
          : "unknown";
    const verdict = classifyOutcome({
      externalWrites,
      callerState,
      harnessError: callerState === "harness-error" ? (w1.message ?? w2.message) : null,
    });
    return { target, scenario, intentKey, externalWrites, callerState, ...verdict, history };
  }

  return {
    target,
    scenario,
    intentKey,
    externalWrites: 0,
    callerState: "harness-error",
    ...classifyOutcome({ externalWrites: 0, callerState: "harness-error", harnessError: `unknown scenario: ${scenario}` }),
    history,
  };
}
