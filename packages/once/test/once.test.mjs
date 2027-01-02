import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once as event } from "node:events";
import { createServer } from "node:http";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  ensureSchema, FailedError, InFlightError, InputMismatchError, listUnknown, NotSentError, NotUnknownError, once, OnceError,
  ResultNotSavedError, settleUnknown, UncertainError,
} from "../index.mjs";
import { open, pool, server } from "./pg.mjs";

const schema = `once_${process.pid}_${Date.now().toString(36)}`;
const table = `${schema}.intents`;
let pg, db;
let keys = 0;
const newKey = (name = "k") => `${name}-${++keys}`;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const stateOf = async (key) => (await db.query(`SELECT state, generation, result, last_error FROM ${table} WHERE key = $1::text`, [key])).rows[0];
const held = async (key) => (await listUnknown(db, { table })).find((write) => write.key === key);
const never = () => assert.fail("do ran again");
const lost = async (options = {}) => {
  const key = newKey("lost");
  await assert.rejects(once(db, { key, table, do: () => { throw new Error("socket hang up"); }, ...options }), UncertainError);
  return key;
};
// Sends, and returns when do has started, so that no other caller can be the first.
const LEASE = 600;
const start = async (key) => {
  let finish, fail, started;
  const running = new Promise((resolve) => { started = resolve; });
  const first = once(db, { key, table, leaseMs: LEASE, do: () => { started(); return new Promise((resolve, reject) => { finish = resolve; fail = reject; }); } });
  first.catch(() => {});
  await Promise.race([running, first]);
  return { first, finish, fail };
};

before(async () => {
  pg = await server();
  db = await pool(pg.dsn, 10);
  await db.query(`CREATE SCHEMA ${schema}`);
  await ensureSchema(db, { table });
});
after(async () => {
  await db?.query(`DROP SCHEMA ${schema} CASCADE`);
  db?.end();
  pg?.stop();
});

describe("schema", () => {
  test("many processes can create it at once", async () => {
    const own = `${schema}.fresh`;
    await Promise.all(Array.from({ length: 10 }, () => ensureSchema(db, { table: own })));
    assert.equal(await once(db, { key: "a", table: own, do: () => 1 }), 1);
    await ensureSchema(db, { table: own });
    assert.equal(await once(db, { key: "a", table: own, do: never }), 1);
  });

  test("without a name it is seigo_once, and a name of 58 characters works", async (t) => {
    const client = await open(pg.dsn);
    t.after(() => client.end());
    await client.query(`SET search_path TO ${schema}`);
    await ensureSchema(client);
    assert.equal(await once(client, { key: "a", do: () => 1 }), 1);
    assert.equal((await client.query(`SELECT count(*)::integer AS n FROM ${schema}.seigo_once`)).rows[0].n, 1);
    await ensureSchema(db, { table: `${schema}.${"t".repeat(58)}` });
    await ensureSchema(db, { table: `${schema}.${"t".repeat(58)}` });
  });

  test("a name that is no plain name is refused before any SQL", async () => {
    const silent = { query: () => assert.fail("SQL ran") };
    for (const bad of ["", "a b", 'a"b', "a;drop table x", "a.b.c", "a'", "1a", "a$seigo$", "ä", "a\n", "t".repeat(59), ".a", null, {}]) {
      await assert.rejects(ensureSchema(silent, { table: bad }), TypeError, String(bad));
      await assert.rejects(once(silent, { key: "k", do: never, table: bad }), TypeError);
      await assert.rejects(listUnknown(silent, { table: bad }), TypeError);
      await assert.rejects(settleUnknown(silent, "k", { disposition: "failed" }, { table: bad }), TypeError);
    }
  });
});

describe("once", () => {
  test("commits the intent before do runs", async (t) => {
    const key = newKey();
    const other = await open(pg.dsn);
    t.after(() => other.end());
    await once(db, {
      key, table,
      do: async () => {
        const { rows } = await other.query(`SELECT state FROM ${table} WHERE key = $1::text`, [key]);
        assert.deepEqual(rows, [{ state: "pending" }]);
      },
    });
  });

  test("each call gets the result as JSON gives it back", async () => {
    for (const [result, want] of [[{ id: "m1", at: new Date(0), none: undefined }, { id: "m1", at: "1970-01-01T00:00:00.000Z" }],
      [undefined, undefined], [null, null], [0, 0], ["", ""], ["\0 ' ü 😀", "\0 ' ü 😀"], [[1, { a: 1e21 }], [1, { a: 1e21 }]]]) {
      const key = newKey("result 'ü");
      assert.deepEqual(await once(db, { key, table, do: () => result }), want);
      assert.deepEqual(await once(db, { key, table, do: never, find: never }), want);
      assert.equal((await stateOf(key)).state, "succeeded");
    }
  });

  test("20 callers with one key send once", async () => {
    for (const waitMs of [0, 10_000]) {
      const key = newKey("crowd");
      let sends = 0;
      const answers = await Promise.allSettled(Array.from({ length: 20 }, () => once(db, {
        key, table, waitMs,
        do: async () => { sends++; await sleep(150); return { send: sends }; },
      })));
      assert.equal(sends, 1);
      const got = answers.filter((a) => a.status === "fulfilled");
      const refused = answers.filter((a) => a.status === "rejected");
      assert.ok(got.length >= 1 && got.every((a) => a.value.send === 1));
      for (const { reason } of refused) {
        assert.ok(reason instanceof InFlightError, reason);
        assert.ok(reason.retryAfterMs > 0 && reason.retryAfterMs <= 60_000);
      }
      if (waitMs > 0) assert.equal(got.length, 20);
      else assert.ok(refused.length > 0);
    }
  });

  test("20 callers of an unknown write do not send, and agree", async () => {
    const key = await lost();
    let finds = 0;
    const answers = await Promise.all(Array.from({ length: 20 }, () => once(db, {
      key, table, do: never, find: async () => { const n = ++finds; await sleep(20); return { found: true, result: n }; },
    })));
    assert.equal(new Set(answers).size, 1);
    assert.equal(await once(db, { key, table, do: never }), answers[0]);
  });

  test("do that throws leaves the write unknown, and find settles it", async () => {
    const key = newKey();
    const cause = new Error("timeout\0 of the target");
    await assert.rejects(once(db, { key, table, do: () => { throw cause; } }), (error) => {
      assert.ok(error instanceof UncertainError && error.code === "UNCERTAIN" && error.key === key && error.generation === 1);
      assert.equal(error.cause, cause);
      return true;
    });
    assert.equal((await held(key)).lastError, "timeout of the target");
    await assert.rejects(once(db, { key, table, do: never }), /there is no find/);
    assert.deepEqual(await once(db, { key, table, do: never, find: () => ({ found: true, result: { id: "m1" } }) }), { id: "m1" });
    assert.deepEqual(await once(db, { key, table, do: never, find: never }), { id: "m1" });
  });

  test("find that sees nothing, throws, or answers something else keeps it unknown", async () => {
    const key = await lost();
    for (const find of [() => ({ found: false }), () => { throw new Error("503"); }, () => undefined, () => true, () => ({ found: "yes", result: 1 }), () => ({ result: 1 })]) {
      for (let i = 0; i < 2; i++) await assert.rejects(once(db, { key, table, do: never, find }), UncertainError);
      assert.equal((await stateOf(key)).state, "unknown");
    }
    assert.equal((await held(key)).generation, 1);
    // The request was only late.
    assert.equal(await once(db, { key, table, do: never, find: () => ({ found: true, result: "late" }) }), "late");
  });

  test("NotSentError lets the next call send", async () => {
    const key = newKey();
    const error = new NotSentError("no route");
    await assert.rejects(once(db, { key, table, do: () => { throw error; } }), (got) => got === error);
    assert.equal(await held(key), undefined);
    // An error that only looks like it does not.
    await assert.rejects(once(db, { key, table, do: () => { throw Object.assign(new Error("x"), { name: "NotSentError" }); } }), UncertainError);
    assert.equal((await held(key)).attempts, 2);
    await assert.rejects(once(db, { key, table, do: never }), UncertainError);
  });

  test("another inputHash is refused in every state", async () => {
    const write = (key, inputHash, send = never) => once(db, { key, table, inputHash, do: send, find: never });
    const states = {
      succeeded: (key) => write(key, "a", () => 1),
      unknown: (key) => assert.rejects(write(key, "a", () => { throw new Error("x"); }), UncertainError),
      not_sent: (key) => assert.rejects(write(key, "a", () => { throw new NotSentError("x"); }), NotSentError),
    };
    for (const [state, make] of Object.entries(states)) {
      const key = newKey("hash");
      await make(key);
      await assert.rejects(write(key, "b"), InputMismatchError);
      assert.equal((await stateOf(key)).state, state);
    }
    const key = newKey("hash");
    await write(key, "a", async () => { await assert.rejects(write(key, "b"), InputMismatchError); return 1; });
    assert.equal(await write(key, "a"), 1);
    assert.equal(await write(key, undefined), 1);
    const bare = newKey("hash");
    await write(bare, undefined, () => 1);
    await assert.rejects(write(bare, "a"), InputMismatchError);
  });

  test("a wrong call is refused before any SQL", async () => {
    const silent = { query: () => assert.fail("SQL ran") };
    const good = { key: "k", do: never };
    for (const bad of [{ key: "" }, { key: 1 }, { key: "x".repeat(513) }, { key: "a\0" }, { key: "a\ud800" }, { do: 1 }, { find: 1 }, { leaseMs: 0 }, { leaseMs: NaN },
      { leaseMs: 1.5 }, { leaseMs: Infinity }, { waitMs: -1 }, { inputHash: "" }, { inputHash: 5 }]) {
      await assert.rejects(once(silent, { ...good, ...bad }), TypeError, JSON.stringify(bad));
    }
    await assert.rejects(once({ query: async () => [] }, good), /must return \{ rows \}/);
  });

  test("nothing is sent in an open transaction", async (t) => {
    const client = await open(pg.dsn);
    t.after(() => client.end());
    for (const end of ["COMMIT", "ROLLBACK"]) {
      const key = newKey("tx");
      await client.query("BEGIN");
      await assert.rejects(once(client, { key, table, do: never }), { code: "IN_TRANSACTION" });
      await client.query(end);
      assert.equal(await once(client, { key, table, do: () => end }), end);
    }
  });

  test("a client that wraps each statement in a transaction for row security works", async (t) => {
    const client = await open(pg.dsn);
    t.after(() => client.end());
    const own = `${schema}.tenants`;
    await ensureSchema(db, { table: own });
    const role = `${schema}_app`;
    await db.query(`CREATE ROLE ${role}`);
    try {
      await db.query(`GRANT USAGE ON SCHEMA ${schema} TO ${role}`);
      await db.query(`GRANT SELECT, INSERT, UPDATE ON ${own} TO ${role}`);
      await db.query(`ALTER TABLE ${own} ENABLE ROW LEVEL SECURITY`);
      await db.query(`CREATE POLICY tenant ON ${own} USING (key LIKE current_setting('app.tenant') || ':%')`);
      const as = (tenant) => ({
        async query(sql, params) {
          await client.query("BEGIN");
          try {
            await client.query(`SET LOCAL ROLE ${role}`);
            await client.query("SELECT set_config('app.tenant', $1::text, true)", [tenant]);
            return await client.query(sql, params);
          } finally {
            await client.query("COMMIT");
          }
        },
      });
      await ensureSchema(as("a"), { table: own }); // may not create anything
      assert.equal(await once(as("a"), { key: "a:1", table: own, do: () => 1 }), 1);
      assert.equal(await once(as("a"), { key: "a:1", table: own, do: never }), 1);
      // The row of another tenant is not there to read, and its key is not free.
      await assert.rejects(once(as("b"), { key: "a:1", table: own, do: never }));
    } finally {
      await db.query(`DROP OWNED BY ${role}`);
      await db.query(`DROP ROLE ${role}`);
    }
  });

  test("a claim that took longer than its lease sends nothing", async () => {
    const key = newKey("slow");
    const slow = { query: async (sql, params) => { const answer = await db.query(sql, params); if (/\bINSERT\b/.test(sql)) await sleep(60); return answer; } };
    await assert.rejects(once(slow, { key, table, leaseMs: 50, do: never }), { code: "NOT_STARTED" });
    assert.equal(await once(db, { key, table, do: () => 1 }), 1);
  });

  test("replaying a saved key takes one database round trip", async () => {
    const key = newKey("replay-1rtt");
    assert.deepEqual(await once(db, { key, table, do: () => ({ ok: true }) }), { ok: true });
    let queries = 0;
    const counted = { query: (sql, params) => { queries++; return db.query(sql, params); } };
    assert.deepEqual(await once(counted, { key, table, do: never }), { ok: true });
    assert.equal(queries, 1);
  });
});

describe("a lease that ends", () => {
  test("another caller asks find, and the first one can still save", async () => {
    const key = newKey("lease");
    const { first, finish } = await start(key);
    await assert.rejects(once(db, { key, table, do: never }), InFlightError);
    assert.equal(await held(key), undefined);
    await sleep(LEASE);
    assert.match((await held(key)).lastError, /the lease ended/);
    await assert.rejects(once(db, { key, table, do: never, find: () => ({ found: false }) }), UncertainError);
    finish("first");
    assert.equal(await first, "first");
    assert.equal(await once(db, { key, table, do: never }), "first");
  });

  test("what find saw first stays, and what a person decided too", async () => {
    for (const settle of [
      (key) => once(db, { key, table, do: never, find: () => ({ found: true, result: "find" }) }),
      (key) => settleUnknown(db, key, { disposition: "failed", note: "no mail" }, { table }),
    ]) {
      const key = newKey("lease");
      const { first, finish } = await start(key);
      await sleep(LEASE);
      const seen = await settle(key);
      finish("first");
      if (seen === "find") {
        assert.equal(await first, "find");
      } else {
        await assert.rejects(first, (error) => error instanceof ResultNotSavedError && error.result === "first" && /state of the row is failed/.test(error.message));
        await assert.rejects(once(db, { key, table, do: never }), FailedError);
      }
    }
  });
});

describe("an answer of find about an older send", () => {
  test("does not settle a newer one", async () => {
    const key = newKey("fence");
    let finish, answer;
    const { first, fail } = await start(key);
    await sleep(LEASE);
    // Somebody asks about the first send. Then it turns out that nothing left, and another caller sends.
    const asked = new Promise((resolve) => { answer = resolve; });
    let asking;
    const started = new Promise((resolve) => { asking = resolve; });
    const old = once(db, { key, table, do: never, find: () => { asking(); return asked; } });
    await started;
    fail(new NotSentError("no route"));
    await assert.rejects(first, NotSentError);
    let sending;
    const sent = new Promise((resolve) => { sending = resolve; });
    const second = once(db, { key, table, do: () => { sending(); return new Promise((resolve) => { finish = resolve; }); } });
    await sent;
    answer({ found: true, result: "old" });
    await assert.rejects(old, ResultNotSavedError);
    assert.deepEqual(await stateOf(key), { state: "pending", generation: 2, result: null, last_error: null });
    finish("second");
    assert.equal(await second, "second");
  });
});

describe("a result that cannot be saved", () => {
  const isSave = (sql) => sql.includes("'succeeded', result");

  test("comes with the error, and the write is unknown", async () => {
    const key = newKey("save");
    let tries = 0;
    const broken = { query: async (sql, params) => { if (isSave(sql)) { tries++; throw new Error("disk full"); } return db.query(sql, params); } };
    await assert.rejects(once(broken, { key, table, do: () => ({ id: "m1" }) }), (error) => {
      assert.ok(error instanceof ResultNotSavedError && error instanceof UncertainError && error.code === "RESULT_NOT_SAVED");
      assert.deepEqual(error.result, { id: "m1" });
      assert.equal(error.cause.message, "disk full");
      return true;
    });
    assert.equal(tries, 3);
    assert.match((await held(key)).lastError, /disk full/);
    await assert.rejects(once(db, { key, table, do: never }), UncertainError);
  });

  test("is saved by a second try, also if the first one worked and its answer was lost", async () => {
    for (const reached of [false, true]) {
      const key = newKey("save");
      let tries = 0;
      const shaky = {
        query: async (sql, params) => {
          if (!isSave(sql) || ++tries > 1) return db.query(sql, params);
          if (reached) await db.query(sql, params);
          throw new Error("connection reset");
        },
      };
      assert.equal(await once(shaky, { key, table, do: () => 7 }), 7);
      assert.equal(await once(db, { key, table, do: never }), 7);
    }
  });

  test("because JSON has no form for it", async () => {
    const loop = {};
    loop.loop = loop;
    for (const result of [loop, 1n, () => {}, Symbol("x")]) {
      const key = newKey("save");
      await assert.rejects(once(db, { key, table, do: () => result }), (error) => error instanceof ResultNotSavedError && error.result === result);
      assert.ok(await held(key));
    }
  });

  test("while the database is away, the lease makes the write unknown", async () => {
    const key = newKey("save");
    let away = false;
    const broken = { query: async (sql, params) => { if (away) throw new Error("gone"); return db.query(sql, params); } };
    await assert.rejects(once(broken, { key, table, leaseMs: LEASE, do: () => { away = true; return 1; } }), ResultNotSavedError);
    await sleep(LEASE);
    assert.ok(await held(key));
  });
});

describe("unknown writes", () => {
  test("are listed with what a person needs, the oldest first", async () => {
    const own = `${schema}.listed`;
    await ensureSchema(db, { table: own });
    const start = Date.now();
    for (const key of ["b", "a", "c"]) {
      await assert.rejects(once(db, { key, table: own, inputHash: "h", do: () => { throw new Error(`no answer for ${key}`); } }), UncertainError);
    }
    await once(db, { key: "done", table: own, do: () => 1 });
    await assert.rejects(once(db, { key: "free", table: own, do: () => { throw new NotSentError(); } }), NotSentError);
    const all = await listUnknown(db, { table: own });
    assert.deepEqual(all.map((write) => write.key), ["b", "a", "c"]);
    const { createdAt, updatedAt, ...first } = all[0];
    assert.deepEqual(first, { key: "b", generation: 1, attempts: 1, inputHash: "h", lastError: "no answer for b" });
    assert.ok(Math.abs(createdAt - start) < 60_000 && updatedAt >= createdAt);
    assert.equal((await listUnknown(db, { table: own, limit: 2 })).length, 2);
  });

  test("are settled for good", async () => {
    const yes = await lost();
    await settleUnknown(db, yes, { disposition: "succeeded", result: { id: "m9" }, note: "seen in Sent Items", expectedGeneration: 1 }, { table });
    assert.deepEqual(await once(db, { key: yes, table, do: never, find: never }), { id: "m9" });
    const no = await lost();
    await settleUnknown(db, no, { disposition: "failed", result: { reason: 1 }, note: "not there" }, { table });
    for (let i = 0; i < 2; i++) {
      await assert.rejects(once(db, { key: no, table, do: never, find: never }), (error) => {
        assert.ok(error instanceof FailedError && error.note === "not there" && /not there/.test(error.message));
        assert.deepEqual(error.result, { reason: 1 });
        return true;
      });
    }
    for (const key of [yes, no]) {
      await assert.rejects(settleUnknown(db, key, { disposition: "succeeded" }, { table }), NotUnknownError);
    }
  });

  test("are not settled by a decision about an older send", async () => {
    const key = newKey("stale");
    await assert.rejects(once(db, { key, table, do: () => { throw new NotSentError(); } }), NotSentError);
    await assert.rejects(once(db, { key, table, do: () => { throw new Error("x"); } }), UncertainError);
    await assert.rejects(settleUnknown(db, key, { disposition: "failed", expectedGeneration: 1 }, { table }), /generation 2 now, not 1/);
    assert.equal((await stateOf(key)).state, "unknown");
    await settleUnknown(db, key, { disposition: "failed", expectedGeneration: (await held(key)).generation }, { table });
  });

  test("nothing else can be settled", async () => {
    await assert.rejects(settleUnknown(db, newKey("none"), { disposition: "failed" }, { table }), /there is no such write/);
    const key = newKey("live");
    await once(db, { key, table, do: () => assert.rejects(settleUnknown(db, key, { disposition: "failed" }, { table }), /its state is pending/) });
    for (const bad of [{ disposition: "unknown" }, {}, { disposition: "failed", expectedGeneration: 0 }]) {
      await assert.rejects(settleUnknown(db, key, bad, { table }), TypeError);
    }
  });

  test("of two people who settle one write, one is refused", async () => {
    const key = await lost();
    const answers = await Promise.allSettled(["succeeded", "failed"].map((disposition) => settleUnknown(db, key, { disposition }, { table })));
    assert.deepEqual(answers.map((a) => a.status).sort(), ["fulfilled", "rejected"]);
    assert.ok(answers.find((a) => a.status === "rejected").reason instanceof OnceError);
  });
});

describe("a process that is killed", () => {
  const writes = new Map();
  let target, url;
  before(async () => {
    // The target of the writes. It counts them, and has no idempotency key.
    target = createServer((request, response) => {
      const { pathname, searchParams } = new URL(request.url, "http://target");
      const key = searchParams.get("key");
      if (pathname === "/send") {
        writes.set(key, (writes.get(key) ?? 0) + 1);
        target.emit("write");
        if (searchParams.has("silent")) return;
      }
      const found = writes.has(key);
      response.end(JSON.stringify(pathname === "/send" ? { id: key } : found ? { found, result: { id: key } } : { found }));
    }).listen(0, "127.0.0.1");
    await event(target, "listening");
    url = `http://127.0.0.1:${target.address().port}`;
  });
  after(() => { target.closeAllConnections(); target.close(); });

  const work = (key, point, leaseMs = 1000) => {
    const child = spawn(process.execPath, [fileURLToPath(new URL("worker.mjs", import.meta.url)), JSON.stringify({ dsn: pg.dsn, table, key, url, point, leaseMs })],
      { stdio: ["ignore", "pipe", "pipe"] });
    child.text = "";
    child.stdout.on("data", (data) => { child.text += data; child.emit("said"); });
    child.stderr.on("data", (data) => { child.text += data; });
    child.done = event(child, "close");
    return child;
  };
  const says = async (child, line) => {
    while (!child.text.includes(line)) {
      assert.ok(child.exitCode === null, child.text);
      await Promise.race([event(child, "said"), child.done]);
    }
  };

  for (const [point, want] of [["claimed", 0], ["before", 0], ["sent", 1], ["answered", 1]]) {
    test(`at the point "${point}" sends no second write`, async () => {
      const key = newKey(`kill-${point}`);
      const arrived = point === "sent" ? event(target, "write") : undefined;
      const child = work(key, point);
      await (arrived ?? says(child, "here"));
      child.kill("SIGKILL");
      const [, signal] = await child.done;
      assert.equal(signal, "SIGKILL");
      assert.equal(writes.get(key) ?? 0, want);
      await sleep(1000);
      assert.ok(await held(key), "a person can see it before anybody calls again");
      // Another process with the same key, twice.
      for (let i = 0; i < 2; i++) {
        const next = work(key, "none");
        const [code] = await next.done;
        assert.equal(code === 0, want === 1, next.text);
        assert.match(next.text, want === 1 ? new RegExp(`{"id":"${key}"}`) : /UncertainError.*find did not see it/);
      }
      assert.equal(writes.get(key) ?? 0, want);
      assert.equal((await stateOf(key)).state, want === 1 ? "succeeded" : "pending");
    });
  }

  test("at any time sends at most one write", async () => {
    await Promise.all(Array.from({ length: 24 }, async (_, i) => {
      const key = newKey("kill-any");
      const child = work(key, "none", 200);
      await says(child, "start");
      await sleep(i * 2);
      child.kill("SIGKILL");
      await child.done;
      await sleep(200);
      const next = work(key, "none", 200);
      await next.done;
      assert.ok((writes.get(key) ?? 0) <= 1, `${key}: ${writes.get(key)} writes`);
      const row = await stateOf(key);
      assert.equal(row.state === "succeeded", writes.get(key) === 1, next.text);
    }));
  });
});
