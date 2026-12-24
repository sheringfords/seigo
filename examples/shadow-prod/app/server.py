"""Serves the billing app's reads over HTTP, and over MCP on /mcp.

SEIGO_SHADOW_ADDR and SEIGO_SHADOW_DATABASE say where to listen and what to read.
With port 0 the system picks a free port, and SEIGO_SHADOW_ADDR_FILE is where to
write which one it was.
"""

import json
import os
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import billing


def customer(conn, customer_id):
    row = conn.execute("SELECT name FROM customers WHERE id = ?", (customer_id,)).fetchone()
    if row is None:
        return 404, {"error": "no such customer"}
    cents = billing.outstanding_cents(conn, customer_id)
    owes = billing.format_money(cents)

    # Clients rely on these names.
    return 200, {"name": row[0], "owes_cents": cents, "owes": owes, "generated_at": time.time_ns()}


class Handler(BaseHTTPRequestHandler):
    def answer(self, handle):
        conn = sqlite3.connect(os.environ["SEIGO_SHADOW_DATABASE"])
        try:
            status, body = handle(conn)
        except Exception as e:  # what a web framework does
            status, body = 500, {"error": type(e).__name__}
        finally:
            conn.close()
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # /customers/<id>
        self.answer(lambda conn: customer(conn, self.path.rpartition("/")[2].partition("?")[0]))

    def do_POST(self):  # an MCP tools/call with {"customer": <id>}
        call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))

        def handle(conn):
            _, found = customer(conn, call["params"]["arguments"]["customer"])
            return 200, {"jsonrpc": "2.0", "id": call["id"], "result": {"content": [{"type": "text", "text": json.dumps(found)}]}}

        self.answer(handle)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    host, port = os.environ["SEIGO_SHADOW_ADDR"].split(":")
    server = HTTPServer((host, int(port)), Handler)
    if "SEIGO_SHADOW_ADDR_FILE" in os.environ:
        with open(os.environ["SEIGO_SHADOW_ADDR_FILE"], "w") as f:
            f.write("%s:%d\n" % server.server_address[:2])
    server.serve_forever()
