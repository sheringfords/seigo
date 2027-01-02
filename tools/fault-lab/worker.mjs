// Real OS child worker executed by the fault lab harness so scenarios can inject
// real SIGKILL (kill -9) at exact protocol checkpoints without timing flakes.
import { ensureSchema, once, UncertainError, InFlightError, FailedError } from "../../packages/once/index.mjs";
import { open } from "../../packages/once/test/pg.mjs";

const cfg = JSON.parse(process.env.FAULT_LAB_WORKER_CONFIG ?? "{}");
const {
  target,
  dsn,
  ledgerUrl,
  intentKey,
  table,
  leaseMs = 400,
  waitMs = 0,
  pauseAt = null, // "before-send" | "after-response-before-save" | null
  workerId = "w1",
} = cfg;

function emit(type, payload) {
  process.stdout.write(`${type}:${JSON.stringify(payload)}\n`);
}

// Block forever after announcing a checkpoint so the parent harness can SIGKILL
// this exact OS process deterministically.
function haltForKill(checkpoint) {
  emit("CHECKPOINT", { workerId, checkpoint });
  return new Promise(() => {});
}

async function sendToLedger() {
  const res = await fetch(`${ledgerUrl}/send`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ intentKey, payload: { workerId } }),
  });
  if (!res.ok) {
    throw new Error(`ledger HTTP ${res.status}`);
  }
  return await res.json();
}

async function findInLedger() {
  const res = await fetch(`${ledgerUrl}/sent?key=${encodeURIComponent(intentKey)}`);
  if (!res.ok) {
    throw new Error(`probe HTTP ${res.status}`);
  }
  const data = await res.json();
  if (Array.isArray(data.items) && data.items.length > 0) {
    return { found: true, result: { id: data.items[0].id, seq: data.items[0].seq } };
  }
  return { found: false };
}

async function runNaiveRetry() {
  if (pauseAt === "before-send") {
    await haltForKill("before-send");
  }
  const result = await sendToLedger();
  if (pauseAt === "after-response-before-save") {
    await haltForKill("after-response-before-save");
  }
  return { state: "succeeded", result };
}

async function runNaiveDbCheck(db) {
  // Classic hand-rolled "check-before-send, insert-after-send" pattern.
  const existing = await db.query(
    `SELECT result FROM ${table} WHERE intent_key = $1`,
    [intentKey],
  );
  if (existing.rows.length > 0) {
    return { state: "succeeded", result: JSON.parse(existing.rows[0].result) };
  }
  if (pauseAt === "before-send") {
    await haltForKill("before-send");
  }
  const result = await sendToLedger();
  if (pauseAt === "after-response-before-save") {
    await haltForKill("after-response-before-save");
  }
  await db.query(
    `INSERT INTO ${table} (intent_key, result) VALUES ($1, $2) ON CONFLICT (intent_key) DO NOTHING`,
    [intentKey, JSON.stringify(result)],
  );
  return { state: "succeeded", result };
}

async function runSeigoOnce(db, mode) {
  const find =
    mode === "seigo-once-blind"
      ? async () => ({ found: false })
      : findInLedger;

  // Wrap db.query so "after-response-before-save" can halt right before seigo-once
  // persists the succeeded result, matching a crash between HTTP 202 and DB save.
  let sent = false;
  const wrappedDb = {
    async query(sql, params) {
      if (
        pauseAt === "after-response-before-save" &&
        sent &&
        /SET\s+state\s*=\s*'succeeded'/i.test(sql)
      ) {
        await haltForKill("after-response-before-save");
      }
      return db.query(sql, params);
    },
  };

  try {
    const result = await once(wrappedDb, {
      key: intentKey,
      table,
      leaseMs,
      waitMs,
      do: async () => {
        if (pauseAt === "before-send") {
          await haltForKill("before-send");
        }
        const out = await sendToLedger();
        sent = true;
        return out;
      },
      find,
    });
    return { state: "succeeded", result };
  } catch (err) {
    if (err instanceof UncertainError || err instanceof InFlightError) {
      return { state: "unknown", error: err.code ?? err.name, message: err.message };
    }
    if (err instanceof FailedError) {
      return { state: "failed", error: err.code ?? err.name, message: err.message };
    }
    throw err;
  }
}

let db = null;
try {
  if (target !== "naive-retry") {
    db = await open(dsn);
    if (target === "naive-db-check") {
      await db.query(
        `CREATE TABLE IF NOT EXISTS ${table} (intent_key TEXT PRIMARY KEY, result TEXT NOT NULL)`,
      );
    } else {
      await ensureSchema(db, { table });
    }
  }

  let outcome;
  if (target === "naive-retry") {
    outcome = await runNaiveRetry();
  } else if (target === "naive-db-check") {
    outcome = await runNaiveDbCheck(db);
  } else {
    outcome = await runSeigoOnce(db, target);
  }
  emit("RESULT", { workerId, ...outcome });
} catch (err) {
  emit("RESULT", {
    workerId,
    state: "harness-error",
    error: err?.name ?? "Error",
    message: err?.message ?? String(err),
  });
  process.exitCode = 1;
} finally {
  if (db) {
    try {
      await db.end();
    } catch {
      // ignore close errors on exit
    }
  }
}
