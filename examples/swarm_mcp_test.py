"""Real multi-process swarm MCP integration test for Seigo.

Exercises:
- 5 concurrent OS `seigo proxy` worker processes launched from 5 separate working
  directories sharing one `--state` SQLite WAL store.
- A real multi-tool stdio MCP server backed by a real SQLite ledger that emits
  server->client notifications, >128KB payloads, stderr logs, and mid-write crashes.
- Webhook alerts on UNCERTAIN and blocked blind replay.
- `seigo watch --json --from-start`, `seigo reconcile`, `seigo proof`, `seigo verify`.
- Zero SQLite lock errors, zero duplicate writes, zero corrupted JSON-RPC frames,
  and zero lingering/zombie child MCP server processes after SIGTERM / EOF.
"""
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

BIN = Path(__file__).resolve().parents[1] / "bin/seigo"

MCP_SERVER_CODE = r'''
import json
import os
import sqlite3
import sys
import time

ledger_db = sys.argv[1]
pid_log = sys.argv[2]

with open(pid_log, "a", encoding="utf-8") as f:
    f.write(f"{os.getpid()}\n")

conn = sqlite3.connect(ledger_db, timeout=15.0)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA busy_timeout=15000;")
conn.execute("""
CREATE TABLE IF NOT EXISTS transfers (
    tx_id TEXT PRIMARY KEY,
    write_count INTEGER NOT NULL DEFAULT 0
)
""")
conn.commit()

def emit(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

sys.stderr.write(f"[mcp-server pid={os.getpid()}] started\n")
sys.stderr.flush()

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    req = json.loads(raw)
    req_id = req.get("id")
    method = req.get("method", "")
    if req_id is None:
        continue

    if method == "initialize":
        emit({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05"}})
    elif method == "tools/list":
        emit({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {"name": "fetch_large_blob", "annotations": {"readOnlyHint": True}},
                    {"name": "record_transfer", "annotations": {"readOnlyHint": False}},
                ]
            },
        })
    elif method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}

        # Emit a server->client notification before answering.
        emit({
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {"tool": name, "progress": 50, "total": 100},
        })

        if name == "fetch_large_blob":
            blob = "X" * (140 * 1024)
            emit({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": blob}], "isError": False},
            })
        elif name == "record_transfer":
            tx_id = args["tx_id"]
            crash_after_write = bool(args.get("crash_after_write", False))
            hang_after_write = bool(args.get("hang_after_write", False))

            conn.execute("""
                INSERT INTO transfers(tx_id, write_count) VALUES (?, 1)
                ON CONFLICT(tx_id) DO UPDATE SET write_count = write_count + 1
            """, (tx_id,))
            conn.commit()
            sys.stderr.write(f"[mcp-server pid={os.getpid()}] committed tx={tx_id}\n")
            sys.stderr.flush()

            if crash_after_write:
                # Crash immediately after SQLite commit before sending ACK.
                os._exit(1)
            if hang_after_write:
                # Hang until killed by parent SIGTERM/SIGKILL.
                time.sleep(30)

            emit({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"committed:{tx_id}"}], "isError": False},
            })
'''


def check(cond, msg):
    if not cond:
        raise RuntimeError(msg)


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def run_proxy_worker(work_dir: Path, state_dir: Path, server_py: Path, ledger_db: Path, pid_log: Path,
                     webhook_url: str, messages: list[dict], timeout: float = 30.0):
    stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"
    proc = subprocess.run(
        [
            str(BIN), "proxy",
            "--scope", "swarm-ledger",
            "--state", str(state_dir),
            "--webhook", webhook_url,
            "--timeout", "10s",
            "--policy-default", "allow",
            "--", sys.executable, str(server_py), str(ledger_db), str(pid_log),
        ],
        cwd=str(work_dir),
        input=stdin_payload,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    check(proc.returncode == 0, f"proxy exited {proc.returncode}: stderr={proc.stderr}")
    check("database is locked" not in proc.stderr.lower(), f"SQLite lock error in stderr: {proc.stderr}")
    check("sqlite_busy" not in proc.stderr.lower(), f"SQLITE_BUSY in stderr: {proc.stderr}")

    frames = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            frames.append(json.loads(line))
        except json.JSONDecodeError as e:
            raise RuntimeError(f"corrupted JSON-RPC frame: {e}: {line[:200]}") from e
    return frames, proc.stderr


def main():
    webhook_events = []
    webhook_lock = threading.Lock()

    class WebhookHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            with webhook_lock:
                webhook_events.append(json.loads(body.decode("utf-8")))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), WebhookHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    webhook_url = f"http://127.0.0.1:{srv.server_port}/alerts"

    try:
        with tempfile.TemporaryDirectory(prefix="seigo-swarm-mcp-") as tmp:
            root = Path(tmp)
            state_dir = root / "shared-state"
            ledger_db = root / "ledger.db"
            pid_log = root / "mcp_pids.txt"
            server_py = root / "mcp_server.py"
            server_py.write_text(MCP_SERVER_CODE, encoding="utf-8")

            worker_dirs = []
            for i in range(5):
                d = root / f"worker-{i}"
                d.mkdir()
                worker_dirs.append(d)

            # 1. Large >128KB payload + server->client notifications + stderr passthrough.
            frames, stderr = run_proxy_worker(
                worker_dirs[0], state_dir, server_py, ledger_db, pid_log, webhook_url,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fetch_large_blob", "arguments": {}, "_meta": {"io.seigo/intent-key": "blob"}}},
                ],
            )
            notifs = [f for f in frames if f.get("method") == "notifications/progress"]
            check(len(notifs) >= 1, f"expected progress notification, got {frames}")
            blob_resp = [f for f in frames if f.get("id") == 3][0]
            blob_text = blob_resp["result"]["content"][0]["text"]
            check(len(blob_text) == 140 * 1024, f"expected 140KB blob, got {len(blob_text)}")
            check("[mcp-server pid=" in stderr, f"expected stderr passthrough, got {stderr}")
            print("1. Large 140KB MCP frame + server notifications + stderr passthrough: OK")

            # 2. 5 concurrent OS swarm workers from 5 separate directories racing on 10 mutating tools.
            tx_ids = [f"swarm-tx-{i:02d}" for i in range(10)]

            def worker_race(worker_idx: int):
                msgs = [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                ]
                for j, tx in enumerate(tx_ids):
                    # Vary JSON argument key ordering across workers under one intent key to test canonical identity!
                    if worker_idx % 2 == 0:
                        args = {"tx_id": tx, "amount": 42}
                    else:
                        args = {"amount": 42, "tx_id": tx}
                    msgs.append({
                        "jsonrpc": "2.0",
                        "id": 10 + j,
                        "method": "tools/call",
                        "params": {"name": "record_transfer", "arguments": args, "_meta": {"io.seigo/intent-key": tx}},
                    })
                return run_proxy_worker(worker_dirs[worker_idx], state_dir, server_py, ledger_db, pid_log, webhook_url, msgs)

            with ThreadPoolExecutor(max_workers=5) as pool:
                race_results = list(pool.map(worker_race, range(5)))
            check(len(race_results) == 5, "expected 5 worker results")

            conn = sqlite3.connect(str(ledger_db))
            for tx in tx_ids:
                row = conn.execute("SELECT write_count FROM transfers WHERE tx_id = ?", (tx,)).fetchone()
                check(row is not None and row[0] == 1, f"duplicate or missing write for {tx}: {row}")
            print("2. 5 concurrent OS swarm workers x 10 mutating MCP calls (50 calls): 0 SQLite lock errors, 0 duplicate writes")

            # 3. Crash mid-write (worker 1) + SIGTERM kill mid-call (worker 2) -> restart both -> blocked blind replay!
            crash_frames, _ = run_proxy_worker(
                worker_dirs[1], state_dir, server_py, ledger_db, pid_log, webhook_url,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                        "name": "record_transfer",
                        "arguments": {"tx_id": "crash-tx-1", "crash_after_write": True},
                        "_meta": {"io.seigo/intent-key": "crash-tx-1"},
                    }},
                ],
            )
            crash_resp = [f for f in crash_frames if f.get("id") == 2][0]
            check(crash_resp["result"]["isError"] and crash_resp["result"]["_meta"]["io.seigo/state"] == "UNCERTAIN", crash_resp)

            # Launch worker 2 that writes then hangs; send SIGTERM to seigo proxy mid-call.
            p_hang = subprocess.Popen(
                [
                    str(BIN), "proxy",
                    "--scope", "swarm-ledger",
                    "--state", str(state_dir),
                    "--webhook", webhook_url,
                    "--policy-default", "allow",
                    "--", sys.executable, str(server_py), str(ledger_db), str(pid_log),
                ],
                cwd=str(worker_dirs[2]),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert p_hang.stdin is not None
            p_hang.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n")
            p_hang.stdin.write(json.dumps({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "record_transfer", "arguments": {"tx_id": "kill-tx-2", "hang_after_write": True},
                           "_meta": {"io.seigo/intent-key": "kill-tx-2"}},
            }) + "\n")
            p_hang.stdin.flush()

            # Wait until ledger confirms kill-tx-2 committed, then SIGTERM seigo proxy.
            deadline = time.time() + 10.0
            while time.time() < deadline:
                row = conn.execute("SELECT write_count FROM transfers WHERE tx_id = 'kill-tx-2'").fetchone()
                if row and row[0] == 1:
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("timed out waiting for kill-tx-2 commit")

            p_hang.send_signal(signal.SIGTERM)
            p_hang.wait(timeout=10)

            # Restart 2 fresh workers retrying crash-tx-1 and kill-tx-2 (reordered args) -> BOTH MUST BLOCK!
            retry1, _ = run_proxy_worker(
                worker_dirs[3], state_dir, server_py, ledger_db, pid_log, webhook_url,
                [{"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
                    "name": "record_transfer",
                    "arguments": {"crash_after_write": True, "tx_id": "crash-tx-1"},
                    "_meta": {"io.seigo/intent-key": "crash-tx-1"},
                }}],
            )
            r1_code = [f for f in retry1 if f.get("id") == 9][0]["result"]["structuredContent"]["seigo"]["code"]
            check(r1_code == "blocked_blind_replay", f"expected blocked_blind_replay for crash-tx-1, got {r1_code}")

            retry2, _ = run_proxy_worker(
                worker_dirs[4], state_dir, server_py, ledger_db, pid_log, webhook_url,
                [{"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {
                    "name": "record_transfer",
                    "arguments": {"hang_after_write": True, "tx_id": "kill-tx-2"},
                    "_meta": {"io.seigo/intent-key": "kill-tx-2"},
                }}],
            )
            r2_code = [f for f in retry2 if f.get("id") == 10][0]["result"]["structuredContent"]["seigo"]["code"]
            check(r2_code == "blocked_blind_replay", f"expected blocked_blind_replay for kill-tx-2, got {r2_code}")

            for tx in ("crash-tx-1", "kill-tx-2"):
                row = conn.execute("SELECT write_count FROM transfers WHERE tx_id = ?", (tx,)).fetchone()
                check(row is not None and row[0] == 1, f"BLIND REPLAY for {tx}: {row}")
            conn.close()
            print("3. Mid-write crash + SIGTERM kill + restarted workers: both blind replays blocked, 0 duplicate writes")

            # 4. Verify webhook alerts fired for UNCERTAIN and blocked_blind_replay.
            time.sleep(0.2)
            with webhook_lock:
                ev_types = {e["event"] for e in webhook_events}
            check("uncertain" in ev_types and "blocked_blind_replay" in ev_types, f"missing webhook alerts: {ev_types}")
            print(f"4. Webhook alerts verified ({len(webhook_events)} alerts delivered: {sorted(ev_types)})")

            # 5. Reconcile crash-tx-1 and verify offline proof + `seigo watch --json --from-start`.
            run_id = [f for f in retry1 if f.get("id") == 9][0]["result"]["structuredContent"]["seigo"]["run_id"]
            rec = subprocess.run(
                [str(BIN), "reconcile", run_id, "--state", str(state_dir),
                 "--disposition", "succeeded", "--reason", "verified in ledger.db"],
                capture_output=True, text=True, check=True,
            )
            check("Reconciled Run" in rec.stdout, rec.stdout)
            proof_json = subprocess.run(
                [str(BIN), "proof", run_id, "--state", str(state_dir), "--format", "json"],
                capture_output=True, text=True, check=True,
            ).stdout
            proof_file = root / "proof.json"
            proof_file.write_text(proof_json, encoding="utf-8")
            ver = subprocess.run([str(BIN), "verify", str(proof_file)], capture_output=True, text=True, check=True)
            check("EVENT SIGNATURES VERIFIED" in ver.stdout, ver.stdout)

            # Verify `seigo watch --json --from-start` streams valid JSON events across all workers.
            watch_proc = subprocess.Popen(
                [str(BIN), "watch", "--state", str(state_dir), "--from-start", "--json", "--interval", "100ms"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            time.sleep(0.4)
            watch_proc.send_signal(signal.SIGTERM)
            w_out, _ = watch_proc.communicate(timeout=5)
            watched = [json.loads(line) for line in w_out.splitlines() if line.strip()]
            check(len(watched) >= 20, f"expected >=20 watched events, got {len(watched)}")
            print(f"5. Reconciliation + offline Ed25519 proof + seigo watch ({len(watched)} JSON events): OK")

            # 6. Verify ZERO lingering/zombie child MCP server processes.
            time.sleep(0.3)
            pids = [int(x.strip()) for x in pid_log.read_text(encoding="utf-8").splitlines() if x.strip()]
            alive = [pid for pid in pids if pid_alive(pid)]
            check(len(alive) == 0, f"lingering child MCP server PIDs detected: {alive}")
            print(f"6. Clean process-group teardown verified across {len(pids)} spawned MCP servers: 0 zombies")
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
