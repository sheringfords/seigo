"""For a target: a service that ``seigo serve`` sends writes to, with
``fence_token_header: true``.

A lock of Seigo's ends after a time, also when the write that holds it is still on its
way. The token of the next write has a higher epoch, so a target that remembers the
highest one can refuse the late write.

The comparison is worth nothing if it is made before the write: another write can come in
between. Both have to be one transaction, so ``transaction`` below is a context manager
that opens it.

The token is not signed. A target has to know in another way that a request is from
Seigo, for example by a credential that only Seigo has.
"""
from __future__ import annotations

import json
import re
from contextlib import contextmanager
from dataclasses import dataclass

from .protocol import parse_fence_token

__all__ = ["Fence", "FenceError", "FenceInvalidError", "FenceMiddleware", "FenceMissingError", "StaleFenceError",
           "advance_fence", "fence_schema", "read_fence", "sql_fences"]


class FenceError(Exception):
    status, code = 500, "fence_store_failed"


class FenceMissingError(FenceError):
    """The request has no fence token."""
    status, code = 428, "fence_token_required"


class FenceInvalidError(FenceError):
    """The token cannot be read, or is for another resource."""
    status, code = 400, "fence_token_invalid"


class StaleFenceError(FenceError):
    """A write with a higher epoch was here already. Seigo takes 409 for an unknown
    outcome, because an earlier attempt with the same key may have been applied."""
    status, code = 409, "stale_fence_token"


@dataclass(frozen=True)
class Fence:
    """The right to write to a resource, as long as no newer one was used.

    ``epoch`` grows each time that the lock of ``resource`` is taken, and ``holder`` is
    the Idempotency-Key of the request.
    """
    resource: str
    epoch: int
    version: int
    holder: str = ""

    def admits(self, last_epoch: int, last_holder: str) -> bool:
        """Whether a write may be applied after the last one. Every new generation has a
        higher epoch. The same epoch is good only for the same holder: that is one
        request which arrived twice."""
        return self.epoch > last_epoch or self.repeats(last_epoch, last_holder)

    def repeats(self, last_epoch: int, last_holder: str) -> bool:
        """Whether this is the write that was applied last. Do not apply it again."""
        return self.epoch == last_epoch and self.holder != "" and self.holder == last_holder


def read_fence(token: str | None, idempotency_key: str | None, resource: str) -> Fence:
    """Read the X-Seigo-Fence-Token of a request.

    ``resource`` is what the request writes to, by the target's own account. Seigo knows
    the resource only from the caller, so a token for another one proves nothing. For a
    caller in a tenant other than the default one, Seigo puts ``tenant/<tenant>/`` in
    front of the resource.
    """
    if not token:
        raise FenceMissingError("the request has no X-Seigo-Fence-Token")
    try:
        name, epoch, version = parse_fence_token(token)
    except ValueError as err:
        raise FenceInvalidError("the fence token cannot be read") from err
    if not resource or name != resource:
        raise FenceInvalidError("the fence token is for another resource")
    if int(epoch) == 0:  # the first lock has the epoch 1
        raise FenceInvalidError("the fence token has no epoch")
    return Fence(name, int(epoch), int(version), idempotency_key or "")


_TABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?")


def fence_schema(table: str) -> str:
    """The table that advance_fence needs, for SQLite and PostgreSQL."""
    return (f"CREATE TABLE IF NOT EXISTS {_checked(table)} "
            "(resource TEXT PRIMARY KEY, last_fence_epoch BIGINT NOT NULL, holder TEXT NOT NULL)")


def _checked(table: str) -> str:
    if not _TABLE.fullmatch(table):
        raise ValueError(f"{table!r} is no name of a table")
    return table


def advance_fence(cursor, fence: Fence, table: str, param: str = "?") -> bool:
    """Compare the fence with the last one and store it, in the transaction of ``cursor``.

    Raises StaleFenceError if the write must not be applied. Returns True if it was
    applied already. ``param`` is the placeholder of the driver: ``?`` for sqlite3 and
    ``%s`` for psycopg. The row stays locked until the transaction ends.
    """
    _checked(table)
    # The comparison is part of the statement that stores the epoch.
    cursor.execute(
        f"INSERT INTO {table} AS t (resource, last_fence_epoch, holder) VALUES ({param}, {param}, {param}) "
        "ON CONFLICT (resource) DO UPDATE SET last_fence_epoch = excluded.last_fence_epoch, holder = excluded.holder "
        "WHERE t.last_fence_epoch < excluded.last_fence_epoch", (fence.resource, fence.epoch, fence.holder))
    if cursor.rowcount > 0:
        return False
    cursor.execute(
        f"UPDATE {table} SET holder = {param} WHERE resource = {param} AND last_fence_epoch = {param} "
        f"AND holder = {param} AND holder <> ''", (fence.holder, fence.resource, fence.epoch, fence.holder))
    if cursor.rowcount > 0:
        return True
    raise StaleFenceError("a write with a newer fence token was applied already")


def sql_fences(connect, table: str, param: str = "?"):
    """A ``transaction`` for FenceMiddleware. ``connect`` opens a DB-API connection, which
    is closed after each request. The write gets its cursor."""
    _checked(table)

    @contextmanager
    def transaction(fence: Fence):
        db = connect()
        try:
            cursor = db.cursor()
            try:
                yield cursor, advance_fence(cursor, fence, table, param)
            except BaseException:
                db.rollback()
                raise
            db.commit()
        finally:
            db.close()

    return transaction


class _Rollback(Exception):
    pass


class FenceMiddleware:
    """WSGI middleware that lets through only writes with a fence token that is not stale.

    ``transaction(fence)`` is a context manager. It opens a transaction, compares the fence
    with the stored one, stores it, and yields ``(tx, repeated)``. It raises StaleFenceError
    unless ``fence.admits``. At the end it commits, or rolls back after an exception, which
    it raises again. ``resource(environ)`` says what a request writes to.

    The app finds the fence, ``tx`` and ``repeated`` in ``environ["seigo.fence"]``,
    ``environ["seigo.tx"]`` and ``environ["seigo.repeated"]``. It writes with ``tx`` only.
    If ``repeated`` is true the write was committed before: the app changes nothing and
    answers as it did the first time. With a status of 400 or more the transaction is
    rolled back. The answer leaves only after the commit.

    A fence does not replace the Idempotency-Key: a retry of the same call after a crash
    comes with the same key and a higher epoch, and the target has to know it by the key.
    """

    def __init__(self, app, transaction, resource):
        self.app, self.transaction, self.resource = app, transaction, resource

    def __call__(self, environ, start_response):
        answer = {}
        body = b""
        try:
            fence = read_fence(environ.get("HTTP_X_SEIGO_FENCE_TOKEN"), environ.get("HTTP_IDEMPOTENCY_KEY"), self.resource(environ))
            try:
                with self.transaction(fence) as (tx, repeated):
                    answer, body = self._run({**environ, "seigo.fence": fence, "seigo.tx": tx, "seigo.repeated": repeated})
                    if int(answer["status"].split(" ", 1)[0]) >= 400:
                        raise _Rollback
            except _Rollback:
                pass
        except FenceError as err:
            return _refuse(start_response, err.status, err.code)
        except Exception:  # whatever failed, the caller cannot know what was committed
            errors = environ.get("wsgi.errors")
            if errors is not None:
                import traceback
                traceback.print_exc(file=errors)
            return _refuse(start_response, FenceError.status, FenceError.code)
        start_response(answer["status"], answer["headers"])
        return [body]

    def _run(self, environ):
        answer, parts = {}, []

        def start_response(status, headers, exc_info=None):
            answer.update(status=status, headers=list(headers))
            return parts.append

        result = self.app(environ, start_response)
        try:
            parts.extend(result)
        finally:
            if hasattr(result, "close"):
                result.close()
        return answer, b"".join(parts)


_REASONS = {400: "Bad Request", 409: "Conflict", 428: "Precondition Required", 500: "Internal Server Error"}


def _refuse(start_response, status, code):
    body = json.dumps({"error": code}).encode()
    start_response(f"{status} {_REASONS[status]}", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
    return [body]
