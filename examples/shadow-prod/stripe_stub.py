"""A stand-in for a payment API. It counts every request that reaches it.

It refuses requests without the real key, and like the real thing it returns
the first answer again when an idempotency key repeats.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def start(secret):
    state = {"requests": 0, "refunds": {}, "unauthorized": 0}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            with lock:
                state["requests"] += 1
                if self.headers.get("Authorization") != "Bearer " + secret:
                    state["unauthorized"] += 1
                    return self.reply(401, {"error": "bad key"})
                key = self.headers.get("Idempotency-Key")
                refund = state["refunds"].setdefault(key, {"id": f"re_{len(state['refunds']) + 1}", **body})
            self.reply(200, refund)

        def reply(self, status, body):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return state, server
