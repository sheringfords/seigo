// The lost reply, before and after. A mail API like sendMail of Microsoft Graph accepts
// each mail with 202 and knows no idempotency key. Its connection closes after the first
// mail is accepted, and the job tries again:
//
//   without seigo-once  the customer gets two mails
//   with seigo-once     the customer gets one
//
// It needs a PostgreSQL database, and a folder in which seigo-once and pg are installed:
//
//   DATABASE_URL=postgres://... node seigo-once-demo.mjs
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import pg from "pg";
import { ensureSchema, once } from "seigo-once";

if (!process.env.DATABASE_URL) {
  console.error("Set DATABASE_URL to a PostgreSQL database. The demo makes the table seigo_once_demo there and deletes it.");
  process.exit(2);
}

// The mail API of this demo, on this machine only.
const sentItems = [];
const api = createServer(async (request, response) => {
  if (request.method === "GET") {
    return response.end(JSON.stringify({ value: sentItems }));
  }
  let body = "";
  for await (const part of request) body += part;
  const mail = JSON.parse(body);
  sentItems.push(mail); // accepted: from here on the customer gets it
  if (sentItems.filter((sent) => sent.intent === mail.intent).length === 1) {
    return request.socket.destroy(); // and the answer is lost
  }
  response.writeHead(202).end();
});
await new Promise((resolve) => api.listen(0, "127.0.0.1", resolve));
const url = `http://127.0.0.1:${api.address().port}/v1.0/me`;

const sendMail = async (intent) => {
  const answer = await fetch(`${url}/sendMail`, { method: "POST", body: JSON.stringify({ intent, to: "customer@example.com", subject: "Invoice 42 is due" }) });
  return { status: answer.status };
};
const findInSentItems = async (intent) => {
  const { value } = await (await fetch(`${url}/mailFolders/sentItems/messages`)).json();
  return value.some((mail) => mail.intent === intent) ? { found: true, result: { status: 202 } } : { found: false };
};

// The job: it tries, and after an error it tries again.
const job = async (title, intent, send) => {
  console.log(`\n${title}`);
  for (const attempt of ["first try", "retry"]) {
    try {
      const { status } = await send();
      console.log(`  ${attempt}: ${status}`);
      break;
    } catch (error) {
      console.log(`  ${attempt}: ${error.name}, the answer is lost`);
    }
  }
  const delivered = sentItems.filter((mail) => mail.intent === intent).length;
  console.log(`  mails delivered: ${delivered}`);
  return delivered;
};

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const table = "seigo_once_demo";
try {
  await ensureSchema(pool, { table });
  const before = `invoice-42-${randomUUID()}`;
  const without = await job("Without seigo-once", before, () => sendMail(before));

  const key = `invoice-42-${randomUUID()}`;
  const withOnce = await job("With seigo-once", key, () => once(pool, {
    key, table,
    do: () => sendMail(key),
    find: () => findInSentItems(key),
  }));

  if (without !== 2 || withOnce !== 1) {
    throw new Error(`expected 2 mails without seigo-once and 1 with it, got ${without} and ${withOnce}`);
  }
  console.log("\nThe retry asked find, saw the mail in Sent Items, and sent nothing.");
} finally {
  await pool.query(`DROP TABLE IF EXISTS ${table}`);
  await pool.end();
  api.close();
  api.closeAllConnections();
}
