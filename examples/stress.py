"""Exercise the built CLI against a non-deduplicating loopback HTTP target."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time

BIN = Path(__file__).resolve().parents[1] / "bin/seigo"
writes = Counter()
received = threading.Event()
release = threading.Event()
lock = threading.Lock()


class Target(BaseHTTPRequestHandler):
    def do_POST(self):
        with lock:
            writes[self.path] += 1
        if self.path.startswith("/kill"):
            received.set()
            release.wait(10)
        if self.path.startswith("/lost"):
            return  # Commit happened, but the caller never gets a response.
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


def check(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def stress(directory, url):
    env = dict(os.environ, SEIGO_WORKDIR=directory)

    def cli(*args, codes=(0,), stdin=None):
        p = subprocess.run([BIN, *args], env=env, cwd=directory, text=True,
                           input=stdin, capture_output=True, timeout=15)
        check(p.returncode in codes, (args, p.returncode, p.stdout, p.stderr))
        return p.stdout + p.stderr

    cli("init")
    post = 'curl -q --noproxy "*" -fsS -m 12 -X POST ' + url
    Path(directory, "seigo.yaml").write_text(f"""version: 1
actions:
  write:
    command: '{post}/"$SEIGO_IDEMPOTENCY_KEY"'
    timeout: 1s
    policy: {{ default: allow }}
  gated:
    command: '{post}/approved'
    require_approval: true
""")
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "seigo_run_action", "arguments": {
                   "action": "gated", "idempotency_key": "gate", "approve": True}}}
    response = json.loads(cli("mcp", stdin=json.dumps(request) + "\n"))
    check(response["result"]["isError"] and not writes, response)
    check("AWAITING_APPROVAL" in cli("run", "gated", "--key", "gate", codes=(4,)), "gate")
    check(not writes, "premature dispatch")
    cli("run", "gated", "--key", "gate", "--approve")
    check(writes["/approved"] == 1, "approval")

    def submit(key):
        return cli("run", "write", "--key", key, codes=(0, 4))

    with ThreadPoolExecutor(16) as pool:
        for i in range(20):
            key = f"race{i}"
            results = list(pool.map(submit, [key] * 16))
            check(any("REPORTED_SUCCESS" in r for r in results), key)
            check(writes["/" + key] == 1, key)
    print("320 calls across 20 keys, 16 workers, one POST per key")

    for i in range(20):
        key = f"lost{i}"
        args = ["run", "write", "--key", key]
        outcome = cli(*args, codes=(3,))
        check("UNCERTAIN" in outcome, key)
        check("BLOCKED" in cli(*args, codes=(3,)), key)
        check(writes["/" + key] == 1, key)
    print("20 dropped responses, all retries blocked")

    run_id = outcome.split("Run ID:")[1].split()[0]

    # Settling as failed before timeout + quiescence grace must be refused.
    early = cli("reconcile", run_id, "--disposition", "failed", "--reason",
                "too early", codes=(1,))
    check("may still be in flight" in early, early)
    time.sleep(6.2)

    def resolve(i):
        return cli("reconcile", run_id, "--disposition", "failed", "--reason",
                   f"operator {i}", codes=(0, 1))

    with ThreadPoolExecutor(8) as pool:
        decisions = list(pool.map(resolve, range(8)))
    check(sum(r.startswith("Reconciled Run ") for r in decisions) == 1, decisions)
    cli("run", "write", "--key", "lost19", codes=(1,))
    check(writes["/lost19"] == 1, "reconciled action replayed")

    print("8 concurrent decisions, one accepted, failed disposition preserved")

    for i in range(20):
        key = f"kill{i}"
        args = ["run", "write", "--key", key]
        received.clear()
        release.clear()
        with subprocess.Popen([BIN, *args], env=env, cwd=directory) as p:
            try:
                check(received.wait(5), key)
                p.kill()
                check(p.wait(timeout=5) == -9, key)
            finally:
                release.set()
        check("BLOCKED" in cli(*args, codes=(3,)), key)
        check(writes["/" + key] == 1, key)
    print("20 SIGKILLs after POST before reply, all retries blocked")


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), Target) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                stress(directory, f"http://127.0.0.1:{server.server_port}")
        finally:
            server.shutdown()
