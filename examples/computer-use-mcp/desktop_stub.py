#!/usr/bin/env python3
"""A computer-use MCP server that touches nothing: it only remembers calls.

    python3 desktop_stub.py [port]      (default 7811; 0 picks a free one)

GET /log lists what reached it. Tools: screenshot {app}, click {app, element}
and type {app, element, text}.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APPS = {"Safari", "Mail", "Finder", "Terminal", "Keychain Access", "System Settings"}
log, answers = [], {}


def call(tool, args):
    if args.get("app") not in APPS:  # a near miss must not act on another app
        return {"isError": True, "content": [{"type": "text", "text": "no such app"}]}
    if tool not in ("screenshot", "click", "type"):
        return {"isError": True, "content": [{"type": "text", "text": "no such tool"}]}
    log.append({"tool": tool, **args})
    return {"content": [{"type": "text", "text": f"{tool} in {args['app']}: ok"}]}


class Handler(BaseHTTPRequestHandler):
    def answer(self, body):
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.answer(log)

    def do_POST(self):
        rpc = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        key = (rpc.get("params") or {}).get("_meta", {}).get("idempotency-key")
        if rpc.get("method") == "tools/call":
            if key not in answers or key is None:
                answers[key] = call(rpc["params"]["name"], rpc["params"].get("arguments", {}))
            result = answers[key]
        elif rpc.get("method") == "tools/list":
            result = {"tools": [{"name": n, "inputSchema": {"type": "object"}} for n in ("screenshot", "click", "type")]}
        else:
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "desktop-stub", "version": "1"}}
        self.answer({"jsonrpc": "2.0", "id": rpc.get("id"), "result": result})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 7811), Handler)
    print(server.server_address[1], flush=True)
    server.serve_forever()
