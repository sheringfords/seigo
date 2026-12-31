#!/usr/bin/env python3
"""Tests of the fence middleware for a target. Run it alone: it needs no server."""
from __future__ import annotations

import pathlib
import random
import sqlite3
import sys
import tempfile
import threading

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from seigo import (  # noqa: E402
    Fence, FenceMiddleware, StaleFenceError, advance_fence, encode_fence_token, fence_schema, sql_fences)


class Target:
    """A target with a table of writes in SQLite."""

    def __init__(self, folder):
        self.path = str(pathlib.Path(folder) / "target.db")
        with self.connect() as db:
            db.execute(fence_schema("fences"))
            db.execute("CREATE TABLE writes (n INTEGER PRIMARY KEY, resource TEXT, epoch INTEGER)")
        self.serve = FenceMiddleware(self.app, sql_fences(self.connect, "fences"), lambda env: "account:" + env["PATH_INFO"][1:])

    def connect(self):
        return sqlite3.connect(self.path, timeout=20)

    def app(self, env, start_response):
        fence = env["seigo.fence"]
        if not env["seigo.repeated"]:
            env["seigo.tx"].execute("INSERT INTO writes (resource, epoch) VALUES (?, ?)", (fence.resource, fence.epoch))
        if env.get("QUERY_STRING") == "refuse":
            start_response("422 Unprocessable Entity", [])
            return [b"no such account"]
        if env.get("QUERY_STRING") == "crash":
            raise RuntimeError("in the middle")
        start_response("201 Created", [("X-Repeated", str(env["seigo.repeated"]))])
        return [b"writ", b"ten"]

    def send(self, path, token=None, key=None, query=""):
        env = {"PATH_INFO": path, "QUERY_STRING": query, "REQUEST_METHOD": "POST"}
        if token:
            env["HTTP_X_SEIGO_FENCE_TOKEN"] = token
        if key:
            env["HTTP_IDEMPOTENCY_KEY"] = key
        said = {}
        body = b"".join(self.serve(env, lambda status, headers: said.update(status=int(status[:3]), headers=dict(headers))))
        return said["status"], body.decode(), said["headers"]

    def epochs(self, resource="account:a"):
        with self.connect() as db:
            return [row[0] for row in db.execute("SELECT epoch FROM writes WHERE resource = ? ORDER BY n", (resource,))]


def test_rule():
    for fence, last, admits, repeats in [
        (Fence("r", 1, 0, "a"), (0, ""), True, False),
        (Fence("r", 8, 0, "a"), (7, "a"), True, False),
        (Fence("r", 7, 0, "a"), (7, "a"), True, True),
        (Fence("r", 7, 0, "b"), (7, "a"), False, False),
        (Fence("r", 7, 0, ""), (7, ""), False, False),
        (Fence("r", 6, 0, "a"), (7, "a"), False, False),
        (Fence("r", 2**53 + 1, 0, "a"), (2**53, "b"), True, False),
    ]:
        assert (fence.admits(*last), fence.repeats(*last)) == (admits, repeats), (fence, last)


def test_middleware(target):
    def a(epoch):
        return encode_fence_token("account:a", epoch, 0)

    for path, token, key, query, status, says, epochs in [
        ("/a", a(5), "k1", "", 201, "written", [5]),
        ("/a", a(5), "k1", "", 201, "written", [5]),  # the same request arrived twice
        ("/a", a(5), "k2", "", 409, "stale_fence_token", [5]),
        ("/a", a(5), None, "", 409, "stale_fence_token", [5]),
        ("/a", a(4), "k1", "", 409, "stale_fence_token", [5]),
        ("/a", a(6), "k1", "", 201, "written", [5, 6]),
        ("/a", a(9), "k3", "refuse", 422, "no such account", [5, 6]),
        ("/a", a(9), "k3", "crash", 500, "fence_store_failed", [5, 6]),
        ("/a", a(7), "k4", "", 201, "written", [5, 6, 7]),  # neither left an epoch behind
        ("/a", None, "k5", "", 428, "fence_token_required", [5, 6, 7]),
        ("/a", "ft1.x.y.z", "k5", "", 400, "fence_token_invalid", [5, 6, 7]),
        ("/a", "nothing", "k5", "", 400, "fence_token_invalid", [5, 6, 7]),
        ("/a", encode_fence_token("account:b", 99, 0), "k5", "", 400, "fence_token_invalid", [5, 6, 7]),
        ("/a", a(0), "k5", "", 400, "fence_token_invalid", [5, 6, 7]),
        ("/b", encode_fence_token("account:b", 1, 0), "k6", "", 201, "written", [5, 6, 7]),
    ]:
        got = target.send(path, token, key, query)
        assert got[0] == status and says in got[1] and target.epochs() == epochs, (path, token, key, query, got, target.epochs())
    assert target.send("/a", a(7), "k4")[2]["X-Repeated"] == "True"


def test_atomic(target):
    """However the writes arrive, they are applied in the order of their epochs."""
    epochs = list(range(1, 31))
    random.shuffle(epochs)
    failed = []

    def one(epoch):
        status, body, _ = target.send("/c", encode_fence_token("account:c", epoch, 0), f"k{epoch}")
        if status not in (201, 409):
            failed.append((status, body))

    threads = [threading.Thread(target=one, args=(e,)) for e in epochs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    applied = target.epochs("account:c")
    assert not failed, failed
    assert applied == sorted(applied) and applied[-1] == 30, applied


def test_own_transaction(target):
    """advance_fence works in a transaction that the target opens itself."""
    with target.connect() as db:
        assert advance_fence(db.cursor(), Fence("own", 3, 0, "k"), "fences") is False
        assert advance_fence(db.cursor(), Fence("own", 3, 0, "k"), "fences") is True
        try:
            advance_fence(db.cursor(), Fence("own", 2, 0, "k"), "fences")
        except StaleFenceError:
            pass
        else:
            raise AssertionError("a stale fence was taken")
    for table in ("f; DROP TABLE writes", "", "1a"):
        try:
            fence_schema(table)
        except ValueError:
            continue
        raise AssertionError(table)


if __name__ == "__main__":
    test_rule()
    with tempfile.TemporaryDirectory() as folder:
        for test in (test_middleware, test_atomic, test_own_transaction):
            sub = pathlib.Path(folder) / test.__name__
            sub.mkdir()
            test(Target(sub))

    # Signed ft2 fence token conformance vectors (both PEM and raw base64url keys).
    import json as _json
    vec_path = pathlib.Path(__file__).resolve().parents[2] / "protocol" / "vectors" / "fence_signed.json"
    vec = _json.loads(vec_path.read_text())
    from seigo import FenceSignatureError, read_fence
    for key in (vec["public_key_pem"], vec["public_key_b64url"]):
        for c in vec["valid"]:
            f = read_fence(c["token"], "k-1", c["resource"], public_key=key)
            assert f.resource == c["resource"] and f.epoch == int(c["epoch"]) and f.version == int(c["version"]), c
        for c in vec["invalid_signature"]:
            try:
                read_fence(c["token"], "k-1", c["resource"], public_key=key)
                raise AssertionError(f"expected FenceSignatureError for {c['name']}")
            except FenceSignatureError as err:
                assert err.status == 401 and err.code == "fence_signature_invalid", err
    print("PASS fence middleware (Python)")
