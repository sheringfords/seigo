// A small PostgreSQL client and a private server for the tests, so that the package
// needs no dependency. It is not for applications.
import { spawnSync } from "node:child_process";
import { createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";

/** Opens one connection. Its query has the form that once needs. */
export async function open(dsn) {
  const url = new URL(dsn);
  const user = decodeURIComponent(url.username);
  const password = decodeURIComponent(url.password);
  const socket = connect({ host: url.hostname, port: Number(url.port) });
  socket.setNoDelay(true);
  let input = Buffer.alloc(0);
  let broken;
  let wake = () => {};
  socket.on("data", (data) => { input = Buffer.concat([input, data]); wake(); });
  socket.on("error", (error) => { broken ??= error; wake(); });
  socket.on("close", () => { broken ??= new Error("the connection is closed"); wake(); });

  const next = async () => {
    while (input.length < 5 || input.length < 1 + input.readInt32BE(1)) {
      if (broken) throw broken;
      await new Promise((resolve) => { wake = resolve; });
    }
    const end = 1 + input.readInt32BE(1);
    const message = { type: String.fromCharCode(input[0]), body: input.subarray(5, end) };
    input = input.subarray(end);
    return message;
  };
  const text = (value) => Buffer.from(`${value}\0`);
  const int = (value, bytes = 4) => { const b = Buffer.alloc(bytes); b.writeIntBE(value, 0, bytes); return b; };
  const message = (type, ...parts) => {
    const body = Buffer.concat(parts);
    return Buffer.concat([Buffer.from(type), int(body.length + 4), body]);
  };
  const problem = (body) => {
    const fields = Object.fromEntries(body.toString().split("\0").filter(Boolean).map((f) => [f[0], f.slice(1)]));
    return Object.assign(new Error(fields.M), { code: fields.C });
  };

  socket.write(message("", int(196608), text("user"), text(user), text("database"), text(url.pathname.slice(1)), text("")));
  let scram;
  for (let ready = false; !ready;) {
    const { type, body } = await next();
    if (type === "E") throw problem(body);
    ready = type === "Z";
    if (type !== "R") continue;
    const kind = body.readInt32BE(0);
    if (kind === 10) {
      const nonce = randomBytes(18).toString("base64");
      scram = { first: `n=,r=${nonce}` };
      const first = Buffer.from(`n,,${scram.first}`);
      socket.write(message("p", text("SCRAM-SHA-256"), int(first.length), first));
    } else if (kind === 11) {
      const server = body.subarray(4).toString();
      const { r, s, i } = Object.fromEntries(server.split(",").map((f) => [f[0], f.slice(2)]));
      const hmac = (secret, data) => createHmac("sha256", secret).update(data).digest();
      const clientKey = hmac(pbkdf2Sync(password, Buffer.from(s, "base64"), Number(i), 32, "sha256"), "Client Key");
      const final = `c=biws,r=${r}`;
      const signature = hmac(createHash("sha256").update(clientKey).digest(), `${scram.first},${server},${final}`);
      socket.write(message("p", Buffer.from(`${final},p=${clientKey.map((b, n) => b ^ signature[n]).toString("base64")}`)));
    } else if (kind !== 0 && kind !== 12) {
      throw new Error(`the test client does not know the authentication ${kind}`);
    }
  }

  const parsers = { 16: (v) => v === "t", 23: Number, 701: Number };
  const ask = async (sql, params) => {
    const values = params.flatMap((value) => {
      if (value !== null && typeof value !== "string") throw new TypeError("once sent a parameter that is no string");
      return value === null ? [int(-1)] : [int(Buffer.byteLength(value)), Buffer.from(value)];
    });
    socket.write(Buffer.concat([
      message("P", text(""), text(sql), int(0, 2)),
      message("B", text(""), text(""), int(0, 2), int(params.length, 2), ...values, int(0, 2)),
      message("D", Buffer.from("P"), text("")),
      message("E", text(""), int(0)),
      message("S"),
    ]));
    const rows = [];
    let columns = [];
    let error;
    for (;;) {
      const { type, body } = await next();
      if (type === "E") error = problem(body);
      if (type === "T") {
        let at = 2;
        columns = Array.from({ length: body.readInt16BE(0) }, () => {
          const end = body.indexOf(0, at);
          const column = { name: body.toString("utf8", at, end), type: body.readInt32BE(end + 7) };
          at = end + 19;
          return column;
        });
      }
      if (type === "D") {
        let at = 2;
        rows.push(Object.fromEntries(columns.map(({ name, type }) => {
          const length = body.readInt32BE(at);
          const value = length < 0 ? null : body.toString("utf8", at + 4, at + 4 + length);
          at += 4 + Math.max(length, 0);
          return [name, value === null ? null : (parsers[type] ?? String)(value)];
        })));
      }
      if (type === "Z") {
        if (error) throw error;
        return { rows };
      }
    }
  };
  let last = Promise.resolve();
  return {
    query(sql, params = []) {
      const answer = last.then(() => ask(sql, params));
      last = answer.catch(() => {});
      return answer;
    },
    end: () => socket.destroy(),
  };
}

/** Opens size connections and gives each statement to one that is free. */
export async function pool(dsn, size) {
  const clients = await Promise.all(Array.from({ length: size }, () => open(dsn)));
  const free = [...clients];
  const waiting = [];
  return {
    async query(sql, params) {
      const client = free.pop() ?? await new Promise((resolve) => waiting.push(resolve));
      try {
        return await client.query(sql, params);
      } finally {
        const turn = waiting.shift();
        turn ? turn(client) : free.push(client);
      }
    },
    end: () => clients.forEach((client) => client.end()),
  };
}

/**
 * Returns the server of SEIGO_ONCE_PG_DSN, or starts a private one on a free port. stop
 * deletes it.
 */
export async function server() {
  if (process.env.SEIGO_ONCE_PG_DSN) {
    return { dsn: process.env.SEIGO_ONCE_PG_DSN, stop() {} };
  }
  const bin = [process.env.SEIGO_ONCE_PG_BIN, ...(process.env.PATH ?? "").split(delimiter)].find((dir) => dir && existsSync(join(dir, "initdb")));
  if (!bin) {
    throw new Error("The tests need PostgreSQL: put initdb in PATH, or set SEIGO_ONCE_PG_BIN or SEIGO_ONCE_PG_DSN");
  }
  const dir = mkdtempSync(join(tmpdir(), "seigo-once-pg-"));
  const port = await new Promise((resolve) => {
    const probe = createServer().listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
  const pg = (program, ...args) => {
    // pg_ctl leaves a server behind that keeps an inherited pipe open, so there is none.
    const { status, error } = spawnSync(join(bin, program), args, { stdio: "ignore" });
    if (status !== 0) {
      const log = join(dir, "log");
      const said = existsSync(log) ? readFileSync(log, "utf8") : "";
      rmSync(dir, { recursive: true, force: true });
      throw new Error(`${program} failed: ${error ?? said}`);
    }
  };
  const data = join(dir, "data");
  pg("initdb", "-D", data, "-U", "once", "-A", "trust", "-E", "UTF8", "--no-locale", "--no-sync");
  pg("pg_ctl", "-D", data, "-w", "-l", join(dir, "log"), "-o", `-p ${port} -c listen_addresses=127.0.0.1 -c unix_socket_directories=''`, "start");
  return {
    dsn: `postgres://once@127.0.0.1:${port}/postgres`,
    stop() {
      pg("pg_ctl", "-D", data, "-m", "immediate", "-w", "stop");
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
