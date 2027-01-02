// Independent external target ledger for the External-Effect Fault Lab (#21).
// Models a non-idempotent write API (HTTP 202 Accepted) whose durable ledger
// is the ground truth for external side effects, independent of any SUT trace.
import { createServer } from "node:http";

/**
 * Starts an independent external target HTTP server on 127.0.0.1:0.
 *
 * Per-key fault rules can be configured via `setRule(intentKey, rule)`:
 * - dropReplyOnAttempt: 1-based attempt number whose TCP socket is destroyed
 *   immediately AFTER the write is durably recorded in the ledger.
 * - responseDelayMs: artificial server-side processing delay before replying.
 * - probeMode: "truthful" | "blind" | "delayed"
 * - visibleAfterMs: for probeMode="delayed", delay before GET /sent sees the write.
 */
export async function startLedger() {
  let seq = 0;
  /** @type {Array<{ seq: number, intentKey: string, payload: unknown, acceptedAt: number, fault: string | null }>} */
  const entries = [];
  /** @type {Map<string, { dropReplyOnAttempt?: number, responseDelayMs?: number, probeMode?: string, visibleAfterMs?: number }>} */
  const rules = new Map();
  /** @type {Map<string, number>} */
  const attemptsByKey = new Map();

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");

    if (req.method === "POST" && url.pathname === "/send") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "invalid json" }));
        return;
      }
      const intentKey = String(body.intentKey ?? "");
      if (!intentKey) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "missing intentKey" }));
        return;
      }

      const rule = rules.get(intentKey) ?? {};
      const attempt = (attemptsByKey.get(intentKey) ?? 0) + 1;
      attemptsByKey.set(intentKey, attempt);

      if (rule.responseDelayMs && rule.responseDelayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, rule.responseDelayMs));
      }

      // Commit to the independent external ledger before any reply fault.
      seq += 1;
      const entry = {
        seq,
        intentKey,
        payload: body.payload ?? null,
        acceptedAt: Date.now(),
        fault: rule.dropReplyOnAttempt === attempt ? "tcp-drop-after-commit" : null,
      };
      entries.push(entry);

      if (rule.dropReplyOnAttempt === attempt) {
        req.socket.destroy();
        return;
      }

      res.writeHead(202, { "content-type": "application/json" });
      res.end(JSON.stringify({ id: `msg-${entry.seq}`, seq: entry.seq, status: 202 }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/sent") {
      const intentKey = url.searchParams.get("key") ?? "";
      const rule = rules.get(intentKey) ?? {};
      const mode = rule.probeMode ?? "truthful";

      if (mode === "blind") {
        res.writeHead(503, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "lookup unavailable" }));
        return;
      }

      const now = Date.now();
      const visibleAfter = mode === "delayed" ? (rule.visibleAfterMs ?? 500) : 0;
      const matching = entries
        .filter((e) => e.intentKey === intentKey && now - e.acceptedAt >= visibleAfter)
        .map((e) => ({ id: `msg-${e.seq}`, seq: e.seq, intentKey: e.intentKey }));

      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ items: matching }));
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not found" }));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  return {
    baseUrl,
    setRule(intentKey, rule) {
      rules.set(intentKey, rule);
    },
    entriesFor(intentKey) {
      return entries.filter((e) => e.intentKey === intentKey);
    },
    allEntries() {
      return [...entries];
    },
    close() {
      return new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
    },
  };
}
