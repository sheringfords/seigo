// The package as an application gets it: packed, installed and used.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
    ["LICENSE-APACHE", "LICENSE-MIT", "README.md", "index.d.mts", "index.mjs", "package.json"]);
  const code = pack.files.filter((file) => /\.[cm]?[jt]s$/.test(file.path));
  const lines = code.reduce((sum, file) => sum + read(file.path).split("\n").length - 1, 0);
  assert.ok(code.length === 2 && lines < 600, `${lines} lines of code`);

  const app = join(dir, "app");
  mkdirSync(app);
  writeFileSync(join(app, "package.json"), '{"name": "app", "private": true, "type": "module"}');
  npm(app, "install", "--offline", "--no-audit", "--no-fund", join(dir, pack.filename));
  // In place of the real pg, with the client of these tests.
  mkdirSync(join(app, "node_modules", "pg"));
  writeFileSync(join(app, "node_modules", "pg", "index.js"), `
    const client = import(${JSON.stringify(new URL("pg.mjs", import.meta.url).href)}).then(({ open }) => open(process.env.DATABASE_URL));
    exports.Pool = class { async query(...args) { return (await client).query(...args); } async end() { (await client).end(); } };`);
  copyFileSync(join(root, "../../examples/seigo-once-demo.mjs"), join(app, "seigo-once-demo.mjs"));
  const out = execFileSync(process.execPath, ["seigo-once-demo.mjs"], { cwd: app, encoding: "utf8", env: { ...process.env, DATABASE_URL: pg.dsn } });
  assert.match(out, /^1\. UncertainError.*\n2\. UncertainError.*\n3\. find sees mail-1.*\n4\. a repeat returns mail-1\. Mails sent: 1\n5\. .*mail-2\n$/);
});
