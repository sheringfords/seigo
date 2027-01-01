// Compiled by npm run check, and never run. It uses the package as an application does.
import * as declared from "../index.mjs";
import { ensureSchema, listUnknown, NotSentError, once, OnceError, ResultNotSavedError, settleUnknown, UncertainError, type Found, type Queryer } from "../index.mjs";

// The shape of the pool of pg.
declare const pool: { query<R = any>(text: string, values?: any[]): Promise<{ rows: R[]; rowCount: number | null }> };
// The shape of a client of postgres.js.
declare const sql: { unsafe(text: string, values?: unknown[]): Promise<Record<string, unknown>[]> };
const wrapped: Queryer = { query: async (text, params) => ({ rows: await sql.unsafe(text, params) }) };

await ensureSchema(pool);
await ensureSchema(wrapped, { table: "app.seigo_once" });

const sent: { id: string } = await once(pool, {
  key: "mail-1",
  do: async () => ({ id: "m1" }),
  find: async (): Promise<Found<{ id: string }>> => ({ found: false }),
  leaseMs: 1000,
  waitMs: 1000,
  inputHash: "h",
});
sent.id satisfies string;
(await once(pool, { key: "k", do: () => {} })) satisfies void;

for (const write of await listUnknown(pool, { limit: 10 })) {
  write.createdAt satisfies Date;
  await settleUnknown(pool, write.key, { disposition: "failed", note: "no mail", expectedGeneration: write.generation });
}

try {
  throw new NotSentError("no route", { cause: 1 });
} catch (error) {
  if (error instanceof ResultNotSavedError) error.result satisfies unknown;
  if (error instanceof UncertainError) error.generation satisfies number;
  if (error instanceof OnceError && error.code === "IN_FLIGHT") error.key satisfies string;
}

// @ts-expect-error: a write needs a key
once(pool, { do: () => 1 });
// @ts-expect-error: find says more than yes
once(pool, { key: "k", do: () => 1, find: () => ({ found: true }) });
// @ts-expect-error: nobody settles a write as unknown
settleUnknown(pool, "k", { disposition: "unknown" });

declared satisfies object;
