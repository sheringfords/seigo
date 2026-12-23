#!/usr/bin/env python3
"""Shadow Production, end to end, with the real server and CLI.

    python3 examples/shadow-prod/demo.py

Needs Go, Git and Python 3; no accounts and no containers. Everything lives in
a temporary directory that is removed at the end.
"""

import json
import os
import pathlib
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import stripe_stub  # noqa: E402

STRIPE_KEY = "demo-live-key-held-by-the-server"


def run(*args, cwd=None, env=None, ok=True):
    p = subprocess.run([str(a) for a in args], cwd=cwd, env=env, capture_output=True, text=True)
    if ok and p.returncode != 0:
        sys.exit(f"command failed: {args}\n{p.stdout}\n{p.stderr}")
    return p


def git(repo, *args):
    return run("git", "-C", repo, "-c", "user.name=Demo", "-c", "user.email=demo@example.invalid", *args).stdout.strip()


def step(text):
    print(f"\n==> {text}")


def check(what, got, want):
    if got != want:
        sys.exit(f"FAILED: {what}: got {got!r}, want {want!r}")
    print(f"    ok: {what}")


def main():
    root = pathlib.Path(tempfile.mkdtemp(prefix="seigo-shadow-demo-")).resolve()
    server = None
    stripe, stripe_server = stripe_stub.start(STRIPE_KEY)
    try:
        step("Building seigo and a small production: a Git repo, a database and a payment API")
        seigo = root / "seigo"
        run("go", "build", "-o", seigo, "./cmd/seigo", cwd=HERE.parent.parent)
        repo, db = root / "prod" / "repo", root / "prod" / "billing.db"
        shutil.copytree(HERE / "app", repo, ignore=shutil.ignore_patterns("__pycache__"))
        run("git", "init", "-q", "-b", "main", repo)
        git(repo, "add", "."), git(repo, "commit", "-qm", "billing app")
        with sqlite3.connect(db) as conn:
            conn.executescript((repo / "migrations" / "001_init.sql").read_text())
            conn.executescript("INSERT INTO customers VALUES (1,'Ada'),(2,'Lin');"
                               "INSERT INTO invoices VALUES (1,1,10000),(2,1,2500),(3,2,7000);")
        conn.close()

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{s.getsockname()[1]}"
        conf = (HERE / "seigo.yaml").read_text()
        for k, v in {"ROOT": root, "STRIPE": f"http://127.0.0.1:{stripe_server.server_port}", "PYTHON": sys.executable}.items():
            conf = conf.replace(f"@{k}@", str(v))
        (root / "seigo.yaml").write_text(conf)
        env = {k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}
        server = subprocess.Popen(
            [seigo, "serve", "--allow-local-shadow-verify", "--listen", url[7:], "--state", root / "state", "--agent-tokens", "coding-agent:agent-tok",
             "--operator-tokens", "release-manager:steward-tok"],
            cwd=root, env={**env, "DEMO_STRIPE_KEY": STRIPE_KEY}, stdout=subprocess.DEVNULL, stderr=open(root / "server.log", "w"))
        for _ in range(100):
            try:
                urllib.request.urlopen(url + "/healthz")
                break
            except OSError:
                time.sleep(0.1)
        else:
            sys.exit((root / "server.log").read_text())

        def shadow(token, *args, ok=True):
            """Run the CLI with nothing but a Seigo token: no key, no database URL."""
            p = run(seigo, "shadow", *args, env={**env, "SEIGO_SERVER": url, "SEIGO_TOKEN": token}, ok=False)
            if ok != (p.returncode == 0):
                sys.exit(f"seigo shadow {args}: exit {p.returncode}\n{p.stdout}\n{p.stderr}")
            return json.loads(p.stdout)

        def refund(sid, key, amount=2500, path="v1/refunds", base=None):
            req = urllib.request.Request(base or f"{url}/v1/shadow/sessions/{sid}/api/stripe/{path}", method="POST",
                                         data=json.dumps({"invoice": 2, "amount": amount}).encode(),
                                         headers={"Authorization": "Bearer agent-tok", "Content-Type": "application/json", "Idempotency-Key": key})
            try:
                return urllib.request.urlopen(req).status
            except urllib.error.HTTPError as e:
                return e.code

        def production():
            conn = sqlite3.connect(db)
            try:
                rows = conn.execute("SELECT COUNT(*), SUM(amount_cents) FROM invoices").fetchone()
                cols = [r[1] for r in conn.execute("PRAGMA table_info(invoices)")]
            finally:
                conn.close()
            return git(repo, "rev-parse", "main"), rows, cols, stripe["requests"]

        before = production()

        step("The agent opens a shadow session and works on copies")
        out = shadow("agent-tok", "create", "--app", "billing")
        sid, clone = out["session"]["id"], pathlib.Path(out["access"]["repository"])
        check("a direct call to the payment API is refused", refund(None, "x", base=f"{url}/proxy/stripe/v1/refunds"), 403)

        check("the agent cannot run its own code on the server", shadow("agent-tok", "verify", sid, ok=False)["error"], "operator_required")

        step("Mistake 1: a migration that deletes invoices, and the same refund twice")
        (clone / "migrations" / "002_refunds.sql").write_text(
            "ALTER TABLE invoices ADD COLUMN refunded_cents INTEGER NOT NULL DEFAULT 0;\n"
            "DELETE FROM invoices WHERE id = 2;\n")
        git(clone, "add", "."), git(clone, "commit", "-qm", "track refunds")
        check("first refund is simulated", refund(sid, "refund-2"), 200)
        check("the same refund under a new key is refused", refund(sid, "refund-2-again"), 403)
        for f in shadow("steward-tok", "verify", sid, ok=False)["session"]["last_verification"]["failures"]:
            print("    blocked:", f)
        check("promotion is impossible", shadow("steward-tok", "promote", sid, ok=False)["error"], "wrong_state")

        step("Mistake 2: main moves, and the merge is clean but the combined code is broken")
        (clone / "migrations" / "002_refunds.sql").write_text(
            "ALTER TABLE invoices ADD COLUMN refunded_cents INTEGER NOT NULL DEFAULT 0;\n"
            "UPDATE invoices SET refunded_cents = 2500 WHERE id = 2;\n")
        (clone / "refunds.py").write_text(
            "import billing\n\n\ndef describe(cents):\n    return 'Refunded ' + billing.format_money(cents)\n")
        (clone / "test_refunds.py").write_text(
            "import unittest\n\nimport refunds\n\n\nclass RefundTest(unittest.TestCase):\n    def test_describe(self):\n"
            "        self.assertEqual(refunds.describe(2500), 'Refunded $25.00')\n")
        git(clone, "add", "."), git(clone, "commit", "-qm", "describe refunds")
        for name in ("billing.py", "test_billing.py"):  # a teammate renames a function
            p = repo / name
            p.write_text(p.read_text().replace("format_money", "format_cents"))
        git(repo, "commit", "-qam", "rename format_money")
        before = (git(repo, "rev-parse", "main"),) + before[1:]
        reset = urllib.request.Request(f"{url}/v1/shadow/sessions/{sid}/api", method="DELETE", headers={"Authorization": "Bearer agent-tok"})
        urllib.request.urlopen(reset)
        check("the refund is rehearsed again, once", refund(sid, "refund-2"), 200)
        for f in shadow("steward-tok", "verify", sid, ok=False)["session"]["last_verification"]["failures"]:
            print("    blocked:", f)
        check("production is untouched (ref, rows, columns, API requests)", production(), before)

        step("The agent fixes the code; verification passes and is signed")
        for name in ("refunds.py",):
            p = clone / name
            p.write_text(p.read_text().replace("format_money", "format_cents"))
        git(clone, "commit", "-qam", "follow the rename")
        check("verified", shadow("steward-tok", "verify", sid)["state"], "VERIFIED")
        check("the agent cannot promote", shadow("agent-tok", "promote", sid, ok=False)["error"].split(":")[0], "forbidden")
        check("production is still untouched", production(), before)

        step("The steward promotes")
        done = shadow("steward-tok", "promote", sid)
        check("promoted", done["state"], "PROMOTED")
        shadow("steward-tok", "promote", sid)  # repeating it changes nothing
        ref, rows, cols, requests = production()
        check("main is the promoted commit", ref, done["receipt"]["code"]["commit"])
        check("the migration ran and no invoice was lost", (rows, "refunded_cents" in cols), ((3, 19500), True))
        check("the payment API was called exactly once, with the real key", (requests, stripe["unauthorized"]), (1, 0))
        check("the shadow copies are gone", (done["cleaned_up"], clone.exists()), (True, False))
        (root / "receipt.json").write_text(json.dumps(done))
        print("   ", run(seigo, "shadow", "check-receipt", "--public-key", root / "state" / "signing.pub", root / "receipt.json").stdout.strip())

        step("An agent with no code repository: database and API only")
        sid = shadow("agent-tok", "create", "--app", "support-credits")["session"]["id"]
        (root / "credit.sql").write_text("UPDATE invoices SET amount_cents = amount_cents - 1000 WHERE id = 3;\n")
        shadow("agent-tok", "changes", sid, root / "credit.sql")
        check("the refund is simulated", refund(sid, "credit-3", amount=1000), 200)
        check("verified", shadow("agent-tok", "verify", sid)["state"], "VERIFIED")
        check("promoted", shadow("steward-tok", "promote", sid)["state"], "PROMOTED")
        check("the credit is applied and the API was called once more", (production()[1], stripe["requests"]), ((3, 18500), 2))
        print("\nAll checks passed.")
    finally:
        if server:
            server.terminate()
            server.wait()
        stripe_server.shutdown()
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
