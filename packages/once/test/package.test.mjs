// The package as an application gets it: packed, installed and used.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import * as once from "../index.mjs";
import { server } from "./pg.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const read = (name) => readFileSync(join(root, name), "utf8");
const manifest = JSON.parse(read("package.json"));
const readme = read("README.md");
let dir, pg;
before(async () => { dir = mkdtempSync(join(tmpdir(), "seigo-once-app-")); pg = await server(); });
after(() => { rmSync(dir, { recursive: true, force: true }); pg?.stop(); });

test("the package has no dependencies", () => {
  for (const field of ["dependencies", "peerDependencies", "optionalDependencies", "devDependencies", "bundleDependencies"]) {
    assert.equal(manifest[field], undefined, field);
  }
  assert.doesNotMatch(read("index.mjs"), /^\s*import\b|\bimport\(|\brequire\(/m);
});

test("the types, the code and the README name the same things", () => {
  const types = read("index.d.mts");
  const declared = [...types.matchAll(/^export (?:function|class) (\w+)/gm)].map((m) => m[1]);
  assert.deepEqual(declared.sort(), Object.keys(once).sort());
  for (const name of declared) assert.ok(readme.includes(name), `the README does not have ${name}`);
  const codes = [...types.match(/type OnceErrorCode =([^;]+);/)[1].matchAll(/"(\w+)"/g)].map((m) => m[1]);
  const documented = [...readme.matchAll(/^\| `\w+Error` \| ([^|]+) \|/gm)].flatMap((m) => [...m[1].matchAll(/`(\w+)`/g)].map((c) => c[1]));
  assert.deepEqual(documented.sort(), codes.sort());
});

test("npm packs under 600 lines and nothing else, and the demo works after an install", () => {
  const npm = (cwd, ...args) => execFileSync("npm", args, { cwd, encoding: "utf8", env: { ...process.env, npm_config_cache: join(dir, "cache") }, stdio: ["ignore", "pipe", "pipe"] });
  const [pack] = JSON.parse(npm(root, "pack", "--json", "--pack-destination", dir));
  assert.deepEqual(pack.files.map((file) => file.path).sort(),
    ["LICENSE", "LICENSE-MIT", "README.md", "index.d.mts", "index.mjs", "package.json"]);
  const code = pack.files.filter((file) => /\.[cm]?[jt]s$/.test(file.path));
  const lines = code.reduce((sum, file) => sum + read(file.path).split("\n").length - 1, 0);
  assert.ok(code.length === 2 && lines < 600, `${lines} lines of code`);

  const app = join(dir, "app");
  mkdirSync(app);
  writeFileSync(join(app, "package.json"), '{"name": "app", "private": true, "type": "module"}');
  npm(app, "install", "--offline", "--no-audit", "--no-fund", join(dir, pack.filename));
  cpSync(fakePg(), join(app, "node_modules", "pg"), { recursive: true });
  copyFileSync(join(root, "../../examples/seigo-once-demo.mjs"), join(app, "seigo-once-demo.mjs"));
  const out = execFileSync(process.execPath, ["seigo-once-demo.mjs"], { cwd: app, encoding: "utf8", timeout: 5000, env: { ...process.env, DATABASE_URL: pg.dsn } });
  sawBoth(out);
});

test("the commands of the repository's README show the lost reply, before and after", () => {
  const front = readFileSync(join(root, "../../README.md"), "utf8");
  const block = front.match(/```bash\n(git clone .*?)```/s)[1];
  const home = join(dir, "home");
  mkdirSync(home);
  symlinkSync(join(root, "../.."), join(home, "seigo"));
  // The clone is this repository, pg is the one below, and the database is that of the test.
  let script = block;
  for (const [from, to] of [[/^git clone --depth 1 https:\/\/github\.com\/sheringfords\/seigo$/m, ""], [/^(npm install .*) pg$/m, `$1 ${fakePg()} --offline --no-audit --no-fund`],
    ["postgres://...", `'${pg.dsn}'`]]) {
    assert.match(script, from instanceof RegExp ? from : /postgres:\/\/\.\.\./);
    script = script.replace(from, to);
  }
  const out = execFileSync("sh", ["-eu", "-c", script], { cwd: home, encoding: "utf8", env: { ...process.env, npm_config_cache: join(dir, "cache") }, stdio: ["ignore", "pipe", "pipe"] });
  sawBoth(out);
  const shown = front.match(/```text\n(Without seigo-once.*?)```/s)[1];
  assert.ok(out.includes(shown), `the README shows\n${shown}\nand the demo says\n${out}`);
});

test("the demo wants to be told which database it uses", () => {
  const { DATABASE_URL, ...env } = process.env;
  const { status, stderr } = spawnSync(process.execPath, ["seigo-once-demo.mjs"], { cwd: join(dir, "app"), encoding: "utf8", env });
  assert.equal(status, 2, DATABASE_URL);
  assert.match(stderr, /Set DATABASE_URL/);
});

function sawBoth(out) {
  const [, without, withOnce] = out.match(/Without seigo-once\n(.*?)\nWith seigo-once\n(.*)/s);
  assert.match(without, /mails delivered: 2\n/);
  assert.match(withOnce, /UncertainError.*\n {2}retry: 202\n {2}mails delivered: 1\n/);
}

// A package pg with the client of these tests, so that nothing is downloaded.
function fakePg() {
  const at = join(dir, "fake-pg");
  mkdirSync(at, { recursive: true });
  writeFileSync(join(at, "package.json"), '{"name": "pg", "version": "0.0.0"}');
  writeFileSync(join(at, "index.js"), `
    const client = import(${JSON.stringify(new URL("pg.mjs", import.meta.url).href)}).then(({ open }) => open(process.env.DATABASE_URL));
    exports.Pool = class { async query(...args) { return (await client).query(...args); } async end() { (await client).end(); } };`);
  return at;
}
