// Compiled by npm run check, and never run. It uses the package as an application does.
import * as declared from "../index.mjs";
import { ensureSchema, FailedError, listUnknown, NotSentError, once, OnceError, ResultNotSavedError, settleUnknown, UncertainError, type Found, type JsonValue, type Queryer, type Settlement } from "../index.mjs";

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

// The README has this one. find does not add undefined to the type.
declare function findInSentItems(key: string): Promise<{ id: string } | undefined>;
const mail = await once(pool, {
  key: "invoice-42-reminder",
  do: async () => ({ id: "m1" }),
  find: async () => {
    const mail = await findInSentItems("invoice-42-reminder");
    return mail ? { found: true, result: { id: mail.id } } : { found: false };
  },
});
mail.id satisfies string;

// A result that JSON changes is refused, at any depth.
class Mail { id = "m1"; send() {} }
// @ts-expect-error: a Date comes back as text
once(pool, { key: "k", do: async () => new Date() });
// @ts-expect-error
once(pool, { key: "k", do: () => new Date() });
// @ts-expect-error
once(pool, { key: "k", do: async () => ({ id: "m1", sent: { at: new Date() } }) });
// @ts-expect-error
once(pool, { key: "k", do: async () => [new Date()] });
// @ts-expect-error
once(pool, { key: "k", do: async (): Promise<string | Date> => "x" });
// @ts-expect-error
once<Date>(pool, { key: "k", do: async () => new Date() });
// @ts-expect-error: find has the same rule
once(pool, { key: "k", do: () => "x", find: () => ({ found: true, result: new Date() }) });
// @ts-expect-error
once(pool, { key: "k", do: () => new Map([["a", 1]]) });
// @ts-expect-error
once(pool, { key: "k", do: () => new Set([1]) });
// @ts-expect-error
once(pool, { key: "k", do: () => 1n });
// @ts-expect-error
once(pool, { key: "k", do: () => Symbol("x") });
// @ts-expect-error
once(pool, { key: "k", do: () => () => 1 });
// @ts-expect-error: methods do not come back
once(pool, { key: "k", do: () => new Mail() });
// @ts-expect-error: undefined in an array comes back as null
once(pool, { key: "k", do: () => [1, undefined] });
// @ts-expect-error: nobody knows what this is
once(pool, { key: "k", do: (): unknown => 1 });
// @ts-expect-error
settleUnknown(pool, "k", { disposition: "succeeded", result: { at: new Date() } });
// @ts-expect-error
settleUnknown(pool, "k", { disposition: "succeeded", result: new Date() });

// What JSON gives back is taken, an interface and any too, and keeps its type.
interface Receipt { id: string; note?: string; lines: readonly { sum: number; tax: number | null }[]; pair: [string, boolean]; next?: Receipt }
declare const receipt: Receipt;
(await once(pool, { key: "k", do: async () => receipt })).next?.lines[0]?.tax satisfies number | null | undefined;
(await once(pool, { key: "k", do: async () => receipt, find: async () => ({ found: true, result: receipt }) })) satisfies Receipt;
(await once(pool, { key: "k", do: async (): Promise<Receipt | undefined> => undefined })) satisfies Receipt | undefined;
(await once(pool, { key: "k", do: async (): Promise<JsonValue> => null })) satisfies JsonValue;
(await once(pool, { key: "k", do: async () => JSON.parse("[]") as any })).anything;
(await once(pool, { key: "k", do: async (): Promise<any[]> => [] })) satisfies any[];
(await once(pool, { key: "k", do: async () => {} })) satisfies void;
await settleUnknown(pool, "k", { disposition: "succeeded", result: receipt });
declare const settlement: Settlement;
await settleUnknown(pool, "k", settlement);
if (Math.random() > 2) new FailedError("k", null, null).result satisfies JsonValue | undefined;

// @ts-expect-error: a write needs a key
once(pool, { do: () => 1 });
// @ts-expect-error: find says more than yes
once(pool, { key: "k", do: () => 1, find: () => ({ found: true }) });
// @ts-expect-error: nobody settles a write as unknown
settleUnknown(pool, "k", { disposition: "unknown" });

declared satisfies object;
