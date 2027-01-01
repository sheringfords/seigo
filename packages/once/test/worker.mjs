// A process that sends one write with once, and stops at a point where the test kills it:
//
//   claimed   the intent is committed, and do has not started
//   before    do has started, and nothing has left
//   sent      the target has the write, and its answer does not come
//   answered  do has the answer, and the result is not saved
//   none      it runs to its end
import { once } from "../index.mjs";
import { open } from "./pg.mjs";

const { dsn, table, key, url, point, leaseMs } = JSON.parse(process.argv[2]);
const stop = () => {
  process.stdout.write("here\n");
  return new Promise(() => { setInterval(() => {}, 1000); });
};
const client = await open(dsn);
const db = {
  async query(sql, params) {
    if (point === "claimed" && sql.includes("txid_current_if_assigned")) await stop();
    if (point === "answered" && sql.includes("'succeeded', result")) await stop();
    return client.query(sql, params);
  },
};
process.stdout.write("start\n");
const result = await once(db, {
  key, table, leaseMs,
  do: async () => {
    if (point === "before") await stop();
    const answer = await fetch(`${url}/send?key=${key}${point === "sent" ? "&silent=1" : ""}`, { method: "POST" });
    return answer.json();
  },
  find: async () => (await fetch(`${url}/find?key=${key}`)).json(),
});
process.stdout.write(`${JSON.stringify(result)}\n`);
client.end();
