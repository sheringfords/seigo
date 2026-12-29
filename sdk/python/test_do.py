#!/usr/bin/env python3
"""Tests of AsyncSeigoClient.do against a running server.

TestDoFromPython in internal/server starts this file with the address of a server whose
clock it can advance, and verifies the receipts that it prints. The target is a SQLite
table without a unique key: an effect that is carried out twice is two rows.
"""
from __future__ import annotations

import asyncio
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from seigo import (  # noqa: E402
    AsyncSeigoClient, EffectFailedError, Finding, InFlightError, NotApplied, PolicyDeniedError, SeigoError, UncertainError)


class Ledger:
    def __init__(self, path: str):
        self.path = path
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS transfers (op TEXT, fence TEXT)")

    def write(self, claim):
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT INTO transfers VALUES (?, ?)", (claim.operation_key, claim.fence_token))
        return {"written": True}

    def rows(self, op=None):
        with sqlite3.connect(self.path) as db:
            return db.execute("SELECT count(*) FROM transfers WHERE ? IS NULL OR op = ?", (op, op)).fetchone()[0]

    def probe(self, claim):
        assert claim.fence_token == ""
        n = self.rows(claim.operation_key)
        return Finding("succeeded" if n else "confirmed_absent", f"{n} rows in transfers", {"rows": n})


def client(url):
    return AsyncSeigoClient(url, token="tok-alice")


def effect(key):
    return {"target": "db", "action": "transfer", "input": {"amount": 5}, "resource_key": f"account:{key}"}


def crash(url, path, key, when):
    """Run in a process of its own, which ends in the middle of the effect."""
    ledger = Ledger(path)

    def fn(claim):
        if when == "after":
            ledger.write(claim)
        os._exit(9)

    asyncio.run(client(url).do(key, fn, ledger.probe, **effect(key)))


def crashed(url, ledger, key, when):
    got = subprocess.run([sys.executable, __file__, url, ledger.path, key, when], timeout=60)
    assert got.returncode == 9, got


def advance(url, seconds):
    urllib.request.urlopen(f"{url}/test/advance?seconds={seconds}", data=b"").close()


async def raises(kind, call):
    try:
        await call
    except SeigoError as err:
        assert type(err) is kind, repr(err)
        return err
    raise AssertionError(f"no {kind.__name__}")


def never(claim):
    raise AssertionError("the function ran again")


async def main(url, folder):
    ledger, api = Ledger(os.path.join(folder, "ledger.db")), client(url)

    def do(key, fn=ledger.write, probe=ledger.probe):
        return api.do(key, fn, probe, **effect(key))

    # It is carried out once, and the key gives the stored outcome from then on.
    first = await do("ok")
    again = await do("ok", never)
    assert first.value == again.value == {"written": True}
    assert (first.repeated, again.repeated) == (False, True) and first.run_id == again.run_id
    receipts = [first.receipt]

    # The process ends after the write: the probe finds it.
    crashed(url, ledger, "after", "after")
    await raises(InFlightError, do("after", never))
    advance(url, 61)
    found = await do("after", never)
    assert found.repeated and found.state == "RECONCILED" and ledger.rows() == 2
    receipts.append(found.receipt)

    # The process ends before the write: too early to say, and then it is done once.
    crashed(url, ledger, "before", "before")
    advance(url, 61)
    early = await raises(UncertainError, do("before", never))
    assert early.retry_after > 0 and ledger.rows() == 2
    advance(url, 60)
    late = await do("before")
    assert not late.repeated and ledger.rows() == 3
    receipts.append(late.receipt)

    # The answer of the target is lost after the write.
    async def lost(claim):
        ledger.write(claim)
        raise ConnectionError("connection reset")

    seen = await do("lost", lost)
    assert not seen.repeated and seen.value is None and ledger.rows() == 4
    receipts.append(seen.receipt)

    # Without a probe the outcome stays unknown, and nothing is repeated.
    err = await raises(UncertainError, do("blind", lost, None))
    assert isinstance(err.__cause__, ConnectionError)
    await raises(UncertainError, do("blind", never, None))
    assert ledger.rows() == 5

    # A probe that fails does not decide.
    def broken(claim):
        raise OSError("no route")

    await raises(UncertainError, do("broken", lost, broken))
    await raises(UncertainError, do("broken", never, broken))
    assert ledger.rows() == 6

    # Nothing changed, for certain.
    def refused(claim):
        raise NotApplied("the account is closed")

    err = await raises(EffectFailedError, do("refused", refused))
    assert "account is closed" in str(err)
    await raises(EffectFailedError, do("refused", never))

    # Cancelled in the middle.
    started = asyncio.Event()

    async def slow(claim):
        ledger.write(claim)
        started.set()
        await asyncio.sleep(60)

    task = asyncio.create_task(do("cancelled", slow))
    await started.wait()
    task.cancel()
    try:
        await task
        raise AssertionError("not cancelled")
    except asyncio.CancelledError:
        pass
    done = await do("cancelled", never)
    assert done.repeated and ledger.rows() == 7

    # It happened, whatever it returned.
    async def odd(claim):
        ledger.write(claim)
        return object()

    assert (await do("odd", odd)).state == "REPORTED_SUCCESS"

    await raises(PolicyDeniedError, api.do("denied", never, target="db", action="drop"))
    for receipt in receipts:
        print(receipt)


if __name__ == "__main__":
    if len(sys.argv) == 5:
        crash(*sys.argv[1:])
        sys.exit("the crash did not happen")
    if len(sys.argv) != 2:
        sys.exit("usage: test_do.py <address>, which TestDoFromPython in internal/server does")
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(main(sys.argv[1], tmp))
