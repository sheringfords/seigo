// The lost answer in a minute: a mail goes out, its answer does not come back, and the
// next call does not send it again. It needs the package pg and a database:
//
//   DATABASE_URL=postgres://... node node_modules/seigo-once/demo.mjs
import { randomUUID } from "node:crypto";
import { createRequire } from "node:module";
import { join } from "node:path";
import { ensureSchema, listUnknown, once, settleUnknown, UncertainError } from "./index.mjs";

// From the folder of the application, where pg is installed.
const pg = createRequire(join(process.cwd(), "app.js"))("pg");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const table = "seigo_once_demo";
const sentItems = new Map();
const lose = async (key) => {
  sentItems.set(key, { id: `mail-${sentItems.size + 1}` });
  throw new Error("the connection closed before the answer");
};

try {
  await ensureSchema(pool, { table });
  const key = `demo-${randomUUID()}`;
  const send = (find) => once(pool, { key, table, do: () => lose(key), find });

  await send().catch((error) => console.log(`1. ${error.name}: the mail may have gone out`));
  await send(() => ({ found: false })).catch((error) => console.log(`2. ${error.name}: find does not see it yet, so nothing is sent`));
  const mail = await send(() => ({ found: true, result: sentItems.get(key) }));
  console.log(`3. find sees ${mail.id}, and once returns it`);
  console.log(`4. a repeat returns ${(await send()).id}. Mails sent: ${sentItems.size}`);

  const other = `demo-${randomUUID()}`;
  await once(pool, { key: other, table, do: () => lose(other) }).catch((error) => {
    if (!(error instanceof UncertainError)) throw error;
  });
  const held = (await listUnknown(pool, { table })).find((write) => write.key === other);
  await settleUnknown(pool, other, { disposition: "succeeded", result: sentItems.get(other), note: "seen in Sent Items", expectedGeneration: held.generation }, { table });
  console.log(`5. a person settles the second mail: ${(await once(pool, { key: other, table, do: () => lose(other) })).id}`);
} finally {
  await pool.query(`DROP TABLE IF EXISTS ${table}`);
  await pool.end();
}
