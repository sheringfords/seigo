"""Live end-to-end test of Python & TypeScript SDKs against `bin/seigo serve`.

Exercises:
1. Policy denial (amount > 100000 -> PolicyDeniedError)
2. Approval workflow (amount >= 5000 -> ApprovalRequiredError -> approve via Control Plane API)
3. Mid-write drop -> UncertainError -> retry auto-reconciles via StripeDriver (0 duplicate writes)
4. Signed Ed25519 proof verification via Control Plane API
5. Circuit breaker trip (max_open_uncertain = 1 -> CircuitBreakerOpenError) + recovery after reconcile
6. Live TypeScript SDK verification against the same running `seigo serve` instance
"""
import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
BIN = REPO_ROOT / "bin/seigo"
AGENT_TOKEN, OPERATOR_TOKEN = secrets.token_hex(24), secrets.token_hex(24)
sys.path.insert(0, str(REPO_ROOT / "sdk/python"))

from seigo import (
    ApprovalRequiredError,
    AsyncSeigoClient,
    CircuitBreakerOpenError,
    PolicyDeniedError,
    SeigoError,
    UncertainError,
)


def check(cond, msg):
    if not cond:
        raise RuntimeError(msg)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def run_python_sdk_suite(seigo_url: str, stripe_writes_ref):
    client = AsyncSeigoClient(seigo_url, token=AGENT_TOKEN)
    operator = AsyncSeigoClient(seigo_url, token=OPERATOR_TOKEN)
    h = await client.health()
    check(h["status"] == "ok" and h["backend"] == "sqlite", f"unexpected health: {h}")

    # Nobody gets in without a token, and an agent approves nothing.
    for who, status in ((AsyncSeigoClient(seigo_url), 401), (client, 403)):
        try:
            await who.approve("run_none")
            raise RuntimeError(f"expected HTTP {status}")
        except SeigoError as e:
            check(e.status == status, f"expected {status}, got {e.status}")

    # 1. Policy denial (amount > 100000)
    try:
        await client.proxy_post("stripe", "v1/refunds", {"amount": 250000, "order": "ord-deny"}, key="refund-ord-deny")
        raise RuntimeError("expected PolicyDeniedError")
    except PolicyDeniedError as e:
        check(e.status == 403, f"expected 403, got {e.status}")
    print("1. Python SDK policy denial (amount=250000 -> PolicyDeniedError): OK")

    # 2. Approval required (amount >= 5000), then approve via Control Plane API
    try:
        await client.proxy_post("stripe", "v1/refunds", {"amount": 7500, "order": "ord-approve"}, key="refund-ord-approve")
        raise RuntimeError("expected ApprovalRequiredError")
    except ApprovalRequiredError as e:
        check(e.run_id, f"missing run_id: {e}")
        approved_run_id = e.run_id
    app = await operator.approve(approved_run_id, actor="oncall-py")
    check(app["approved"] is True and app["run"]["State"] == "REPORTED_SUCCESS", app)
    ver = await operator.verify_proof(approved_run_id)
    check(ver["valid"] is True, ver)
    print("2. Python SDK approval gate + Control Plane approve + Ed25519 proof verify: OK")

    # 3. Mid-write drop -> UncertainError -> retry via @client.guard auto-reconciles via StripeDriver!
    @client.guard("stripe", "v1/refunds", key=lambda order, amount: f"refund-{order}")
    async def refund_tool(order: str, amount: int):
        return {"amount": amount, "order": order, "drop_ack": True}

    try:
        await refund_tool("ord-drop", 1000)
        raise RuntimeError("expected UncertainError on drop_ack")
    except UncertainError as e:
        check(e.status == 502 and e.run_id, f"unexpected UncertainError: {e}")

    rec = await refund_tool("ord-drop", 1000)
    check(rec.get("auto_reconciled") is True and rec.get("state") == "RECONCILED", rec)
    check(stripe_writes_ref["count"] == 2, f"expected 2 stripe writes (0 duplicates), got {stripe_writes_ref['count']}")
    print("3. Python SDK @client.guard mid-write drop -> StripeDriver auto-reconcile (0 duplicates): OK")

    # 4. Circuit breaker trip (max_open_uncertain = 1)
    try:
        await client.proxy_post("broken", "fail", {"job": "j1"}, key="j1")
        raise RuntimeError("expected UncertainError from broken target")
    except UncertainError as e:
        broken_run_id = e.run_id

    try:
        await client.proxy_post("stripe", "v1/refunds", {"amount": 200, "order": "ord-blocked-by-cb"}, key="refund-ord-blocked-by-cb")
        raise RuntimeError("expected CircuitBreakerOpenError")
    except CircuitBreakerOpenError as e:
        check(e.status == 503, f"expected 503, got {e.status}")
    print("4. Python SDK circuit breaker tripped at max_open_uncertain=1 (CircuitBreakerOpenError): OK")

    # Reconcile broken run after its quiescence window (1s timeout + 5s grace) -> circuit closes!
    await asyncio.sleep(6.2)
    await operator.reconcile(broken_run_id, "failed", "confirmed broken target did not commit", actor="oncall-py")
    h2 = await operator.health(deep=True)
    check(h2["circuit_breaker"]["open"] is False, h2)


def run_ts_sdk_check(seigo_url: str, work_dir: Path):
    ts_runner = f"""
import {{ SeigoClient, PolicyDeniedError, seigoGuard }} from "{(REPO_ROOT / 'sdk/ts/seigo.mjs').as_posix()}";

const client = new SeigoClient("{seigo_url}", {{ token: process.env.SEIGO_TOKEN }});
const health = await client.health();
if (health.status !== "ok") throw new Error("health not ok");

let denied = false;
try {{
  await client.proxyPost("stripe", "v1/refunds", {{ amount: 500000, order: "ts-deny" }}, {{ key: "refund-ts-deny" }});
}} catch (e) {{
  if (e instanceof PolicyDeniedError) denied = true;
}}
if (!denied) throw new Error("TS SDK did not raise PolicyDeniedError");

const guardedRefund = seigoGuard(client, "stripe", "v1/refunds", (order, amount) => ({{
  order,
  amount,
}}), (order) => `refund-${{order}}`);
const res = await guardedRefund("ts-ok-1", 500);
if (res.status !== "succeeded") throw new Error("unexpected TS refund result: " + JSON.stringify(res));
console.log("5. TypeScript/ESM SDK live against seigo serve (health + PolicyDeniedError + seigoGuard): OK");
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", ts_runner],
        capture_output=True, text=True, timeout=15, env={**os.environ, "SEIGO_TOKEN": AGENT_TOKEN},
    )
    if proc.returncode != 0:
        raise RuntimeError(f"TS SDK test failed (exit {proc.returncode}):\nstdout={proc.stdout}\nstderr={proc.stderr}")
    print(proc.stdout.strip())


def main():
    stripe_writes = {"count": 0}
    committed = {}
    lock = threading.Lock()

    class MockUpstream(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            if self.path == "/fail":
                self.send_response(500)
                self.end_headers()
                return
            if self.path == "/v1/refunds":
                idem = self.headers.get("Idempotency-Key", "")
                with lock:
                    stripe_writes["count"] += 1
                    committed[idem] = f"re_{stripe_writes['count']}"
                if body.get("drop_ack"):
                    self.send_response(500)
                    self.end_headers()
                    return
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"id": committed[idem], "status": "succeeded"}).encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self):
            if self.path.startswith("/v1/refunds"):
                with lock:
                    data = [
                        {"id": oid, "status": "succeeded", "idempotency_key": k, "metadata": {"seigo_key": k}}
                        for k, oid in committed.items()
                    ]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"has_more": False, "data": data}).encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):
            pass

    mock_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockUpstream)
    threading.Thread(target=mock_srv.serve_forever, daemon=True).start()
    mock_url = f"http://127.0.0.1:{mock_srv.server_port}"

    seigo_port = free_port()
    seigo_url = f"http://127.0.0.1:{seigo_port}"

    try:
        with tempfile.TemporaryDirectory(prefix="seigo-sdk-e2e-") as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            (root / "seigo.yaml").write_text(f"""version: 1
circuit_breaker:
  max_open_uncertain: 1
  global_circuit: true
targets:
  stripe:
    base_url: "{mock_url}"
    policy:
      deny_if: "amount > 100000"
      require_approval_if: "amount >= 5000"
      auto_approve_if: "amount < 5000"
    reconcile:
      driver: stripe
      base_url: "{mock_url}"
      resource: refunds
  broken:
    base_url: "{mock_url}"
    policy: {{ default: allow }}
    timeout: "1s"
""", encoding="utf-8")

            proc = subprocess.Popen(
                [str(BIN), "serve", "--listen", f"127.0.0.1:{seigo_port}", "--state", str(state_dir)],
                cwd=str(root),
                env={**os.environ, "SEIGO_AGENT_TOKEN": AGENT_TOKEN, "SEIGO_OPERATOR_TOKEN": OPERATOR_TOKEN},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                # Wait for server to listen.
                deadline = time.time() + 10.0
                while time.time() < deadline:
                    try:
                        asyncio.run(AsyncSeigoClient(seigo_url).health())
                        break
                    except Exception:
                        time.sleep(0.05)
                else:
                    raise RuntimeError("seigo serve failed to start")

                asyncio.run(run_python_sdk_suite(seigo_url, stripe_writes))
                run_ts_sdk_check(seigo_url, root)
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
    finally:
        mock_srv.shutdown()


if __name__ == "__main__":
    main()
