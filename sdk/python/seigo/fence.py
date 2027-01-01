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

import base64
import hashlib
import json
import re
from contextlib import contextmanager
from dataclasses import dataclass

from .protocol import parse_fence_token_parts

__all__ = ["Fence", "FenceError", "FenceInvalidError", "FenceMiddleware", "FenceMissingError",
           "FenceSignatureError", "StaleFenceError",
           "advance_fence", "fence_schema", "read_fence", "sql_fences"]


class FenceError(Exception):
    status, code = 500, "fence_store_failed"


class FenceMissingError(FenceError):
    """The request has no fence token."""
    status, code = 428, "fence_token_required"


class FenceInvalidError(FenceError):
    """The token cannot be read, or is for another resource."""
    status, code = 400, "fence_token_invalid"


class FenceSignatureError(FenceError):
    """The fence token signature is missing or invalid."""
    status, code = 401, "fence_signature_invalid"


_FENCE_V2_DOMAIN = b"seigo.fence.v2\x00"
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

# Pure-Python RFC 8032 Ed25519 verification (zero third-party dependencies).
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, -1, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_BY = (4 * pow(5, -1, _ED_P)) % _ED_P


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = ((y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_P)) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BX = _ed_recover_x(_ED_BY, 0)
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_mul(pt, s: int):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _ed_add(q, pt)
        pt = _ed_add(pt, pt)
        s >>= 1
    return q


def _ed_decode(b: bytes):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED_P)


def _ed_eq(p1, p2) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % _ED_P == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % _ED_P == 0


def _decode_public_key(key: bytes | str) -> bytes:
    if isinstance(key, str):
        s = key.strip()
        if "BEGIN PUBLIC KEY" in s:
            body = "".join(line.strip() for line in s.splitlines() if not line.startswith("-----"))
            der = base64.b64decode(body)
            if len(der) == len(_ED25519_SPKI_PREFIX) + 32 and der.startswith(_ED25519_SPKI_PREFIX):
                return der[len(_ED25519_SPKI_PREFIX):]
            raise ValueError("unsupported Ed25519 PEM public key")
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        if len(raw) == 32:
            return raw
        raise ValueError("invalid Ed25519 public key")
    if isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
        if raw.startswith(b"-----BEGIN PUBLIC KEY-----"):
            return _decode_public_key(raw.decode("ascii"))
        if len(raw) == 32:
            return raw
        if len(raw) == len(_ED25519_SPKI_PREFIX) + 32 and raw.startswith(_ED25519_SPKI_PREFIX):
            return raw[len(_ED25519_SPKI_PREFIX):]
    raise ValueError("invalid Ed25519 public key")


def _ed25519_verify(pub_key: bytes | str, message: bytes, sig: bytes) -> bool:
    try:
        pub = _decode_public_key(pub_key)
    except ValueError:
        return False
    if len(sig) != 64:
        return False
    r_pt = _ed_decode(sig[:32])
    a_pt = _ed_decode(pub)
    if r_pt is None or a_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + message).digest(), "little") % _ED_L
    return _ed_eq(_ed_mul(_ED_B, s), _ed_add(r_pt, _ed_mul(a_pt, k)))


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


def read_fence(token: str | None, idempotency_key: str | None, resource: str, public_key: bytes | str | None = None) -> Fence:
    """Read the X-Seigo-Fence-Token of a request.

    ``resource`` is what the request writes to, by the target's own account. Seigo knows
    the resource only from the caller, so a token for another one proves nothing. For a
    caller in a tenant other than the default one, Seigo puts ``tenant/<tenant>/`` in
    front of the resource. When ``public_key`` is set, the token must be a signed ft2
    token verified against that Ed25519 public key.
    """
    if not token:
        raise FenceMissingError("the request has no X-Seigo-Fence-Token")
    try:
        name, epoch, version, sig = parse_fence_token_parts(token)
    except ValueError as err:
        raise FenceInvalidError("the fence token cannot be read") from err
    if not resource or name != resource:
        raise FenceInvalidError("the fence token is for another resource")
    if int(epoch) == 0:  # the first lock has the epoch 1
        raise FenceInvalidError("the fence token has no epoch")
    if public_key is not None:
        if sig is None:
            raise FenceSignatureError("the fence token is unsigned")
        enc_res = base64.urlsafe_b64encode(name.encode("utf-8")).decode("ascii").rstrip("=")
        payload = f"ft2.{enc_res}.{epoch}.{version}".encode("ascii")
        if not _ed25519_verify(public_key, _FENCE_V2_DOMAIN + payload, sig):
            raise FenceSignatureError("the fence token signature is invalid")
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

    def __init__(self, app, transaction, resource, public_key=None):
        self.app, self.transaction, self.resource, self.public_key = app, transaction, resource, public_key

    def __call__(self, environ, start_response):
        answer = {}
        body = b""
        try:
            fence = read_fence(environ.get("HTTP_X_SEIGO_FENCE_TOKEN"), environ.get("HTTP_IDEMPOTENCY_KEY"), self.resource(environ), public_key=self.public_key)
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


_REASONS = {400: "Bad Request", 401: "Unauthorized", 409: "Conflict", 428: "Precondition Required", 500: "Internal Server Error"}


def _refuse(start_response, status, code):
    body = json.dumps({"error": code}).encode()
    start_response(f"{status} {_REASONS[status]}", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
    return [body]
