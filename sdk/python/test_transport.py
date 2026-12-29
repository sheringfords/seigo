#!/usr/bin/env python3
"""How AsyncSeigoClient.do treats redirects and answers that do not come, with real servers."""
from __future__ import annotations

import asyncio
import json
import pathlib
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from seigo import AsyncSeigoClient, Finding, SeigoError, UncertainError  # noqa: E402


class Fake:
    """A server that grants every claim. trouble(handler, step, n) may answer instead."""

    def __init__(self, trouble):
        self.got = {}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.do_POST()

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                step = self.path.rsplit("/", 1)[-1]
                fake.got.setdefault(step, []).append(body)
                try:
                    if not trouble(self, step, len(fake.got[step])):
                        self.answer(200, fake.usual(step, body))
                except OSError:
                    pass  # the client has left

            def answer(self, status, data, **headers):
                raw = json.dumps(data).encode()
                self.send_response(status)
                for name, value in {"Content-Length": str(len(raw)), **headers}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.block_on_close = False
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    @staticmethod
    def usual(step, body):
        out = {"run_id": "run_1", "operation_key": "op", "state": "DISPATCHED", "server_time": "2026-01-02T03:04:05Z"}
        if step == "prepare":
            out["decision"] = "claim"
        elif step == "claim":
            out.update(dispatch_owner="the-owner", dispatch_generation=1, fence_token="ft1.x.1.0", timeout_ms=5000)
        elif step == "settle":
            out.update(outcome=json.loads(body)["outcome"], state="REPORTED_SUCCESS", receipt="{}")
        return out

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()


async def redirects():
    for status in (301, 302, 303, 307, 308):
        for at in ("prepare", "claim", "settle", "reconcile"):
            with Fake(lambda *a: False) as other:
                def redirect(handler, step, n):
                    if step == at:
                        handler.answer(status, {"run_id": "run_1", "outcome": "succeeded", "decision": "settled", "state": "VERIFIED", "receipt": "{}"},
                                       Location=other.url + handler.path)
                    return step == at

                with Fake(redirect) as srv:
                    ran = []

                    def fn(claim):
                        ran.append(claim)
                        if at == "reconcile":
                            raise OSError("lost")
                        return "the-result"

                    try:
                        got = await AsyncSeigoClient(srv.url, token="the-token").do("k", fn, lambda c: Finding("succeeded"), target="db", action="transfer")
                        raise AssertionError(f"{status} {at}: {got}")
                    except SeigoError as err:
                        assert "redirect" in str(err), err
                        late = at in ("settle", "reconcile")
                        assert isinstance(err, UncertainError) == late and len(ran) == late, (status, at, err, ran)
                    assert not other.got, f"{status} {at}: the other server got {other.got}"


async def stalls():
    for trickle in (False, True):
        for step_, stalled, tries, settled in (("settle", 1, 2, True), ("settle", 99, 4, False), ("claim", 99, 1, False), ("prepare", 99, 1, False)):
            done = threading.Event()

            def stall(handler, step, n):
                if step != step_ or n > stalled:
                    return False
                if trickle:
                    handler.send_response(200)
                    handler.end_headers()
                    while not done.wait(0.02):
                        handler.wfile.write(b" ")
                        handler.wfile.flush()
                else:
                    done.wait(60)
                return True

            with Fake(stall) as srv:
                start = time.monotonic()
                try:
                    await AsyncSeigoClient(srv.url, timeout=0.3).do("k", lambda c: 1, target="db", action="transfer")
                    assert settled, f"{step_} settled"
                except (OSError, UncertainError) as err:
                    assert not settled and isinstance(err, UncertainError) == (step_ == "settle"), repr(err)
                assert time.monotonic() - start < 10, "it took too long"
                assert len(srv.got[step_]) == tries, srv.got
                done.set()


async def unreadable():
    """An answer that is empty, cut off or silent about the outcome settles nothing."""
    for answer in (b"", b" \n\t ", b'{"outcome":', b"null", b"[]", b"{}"):
        for bad, tries in ((1, 2), (99, 4)):
            def reply(handler, step, n):
                if step != "settle" or n > bad:
                    return False
                handler.send_response(200)
                handler.end_headers()
                handler.wfile.write(answer)
                return True

            with Fake(reply) as srv:
                try:
                    await AsyncSeigoClient(srv.url).do("k", lambda c: 1, target="db", action="transfer")
                    assert bad == 1, answer
                except UncertainError:
                    assert bad == 99, answer
                assert len(srv.got["settle"]) == tries, (answer, srv.got)


async def main():
    await redirects()
    await stalls()
    await unreadable()
    print("PASS transport of do (Python): redirects, stalled and unreadable answers")


asyncio.run(main())
