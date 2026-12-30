"""Zero-dependency native async Python SDK for `seigo serve`."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from functools import wraps
import http.client
import inspect
import json
import ipaddress
import socket
import threading
from typing import Any, Awaitable, Callable, Dict, Optional
import urllib.error
import urllib.parse
import urllib.request

from .problem import classify, classify_proxy, code_of, from_target, header, outcome_of

class SeigoError(RuntimeError):
    def __init__(self, message: str, *, status: int = 0, run_id: Optional[str] = None, payload: Optional[Dict[str, Any]] = None,
                 from_target: bool = False):
        super().__init__(message)
        self.status = status
        self.run_id = run_id
        self.payload = payload or {}
        # Whether the target wrote the payload. Then it is no statement of Seigo's, and
        # code, outcome, retryable and retry_after say nothing.
        self.from_target = from_target
        self._said = {} if from_target else self.payload

    @property
    def retry_after(self) -> float:
        """Seconds until the same call can lead further, or 0."""
        return float(self._said.get("retry_after_ms") or 0) / 1000

    @property
    def code(self) -> str:
        """The stable code of the answer, such as ``idempotency_conflict``, or ""."""
        return code_of(self._said)

    @property
    def outcome(self) -> str:
        """What is known about the effect: ``done``, ``failed``, ``refused``,
        ``awaiting_approval``, ``uncertain``, ``retry``, or "" if the answer does not say."""
        return outcome_of(self._said)

    @property
    def retryable(self) -> bool:
        """Whether the same call may be sent again."""
        return self._said.get("retryable") is True


class UncertainError(SeigoError):
    """Raised when an operation enters UNCERTAIN or blocks blind replay."""


class ApprovalRequiredError(SeigoError):
    """Raised when policy requires human approval before dispatch."""


class RefusedError(SeigoError):
    """Raised when Seigo did not carry out the call and never will as it is: it is not
    valid, its key was used for another call, or its session is over. ``code`` says why."""


class PolicyDeniedError(RefusedError):
    """Raised when a policy, a grant or another check denies the operation."""


class CircuitBreakerOpenError(SeigoError):
    """Raised when calls are paused by a circuit breaker or a rate limit, or the server
    has too much work at once. Nothing was sent."""


class InFlightError(SeigoError):
    """Raised when somebody else holds the claim of an effect, or its resource."""


class EffectFailedError(SeigoError):
    """Raised when an effect did not happen, and never will under its key."""


_KINDS: Dict[str, type[SeigoError]] = {
    "approval": ApprovalRequiredError, "uncertain": UncertainError, "in_flight": InFlightError, "circuit": CircuitBreakerOpenError,
    "denied": PolicyDeniedError, "refused": RefusedError, "failed": EffectFailedError, "other": SeigoError,
}


def _error(kind: str, status: int, data: Dict[str, Any], otherwise: str, run_id: Optional[str] = None) -> SeigoError:
    """The exception for an answer of a kind that problem.classify found."""
    said = [data.get(name) for name in ("detail", "message", "error")]
    text = next((s for s in said if isinstance(s, str) and s), otherwise)
    return _KINDS[kind](text, status=status, run_id=data.get("run_id") or run_id, payload=data)


class NotApplied(Exception):
    """Raise it from the function of ``do`` when it is certain that nothing changed: a
    transaction that was rolled back, a request that was refused as invalid. A timeout
    or a broken connection is no such proof."""


@dataclass(frozen=True)
class Claim:
    """The right to carry out an effect once.

    ``operation_key`` is the same for every attempt. Store it with the change, so that
    the probe finds the change by it. ``fence_token`` grows with each claim of the same
    resource, so that a target can refuse a worker that comes back late. A probe gets
    none."""

    run_id: str
    operation_key: str
    fence_token: str = ""
    generation: int = 0
    timeout: float = 0.0


@dataclass(frozen=True)
class Finding:
    """What a probe found: ``succeeded``, ``failed``, ``confirmed_absent`` or
    ``inconclusive``. ``reason`` says what was read."""

    verdict: str
    reason: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EffectResult:
    """An effect that succeeded. ``value`` is what the function returned, and None when
    a probe settled the effect. ``receipt`` is the signed evidence: keep the text as it
    is, ``seigo verify`` checks it without the server. ``repeated`` is true if this call
    did not run the function."""

    run_id: str
    state: str
    value: Any
    receipt: str
    repeated: bool


_MAX_REASON = 1000  # bytes, which is what the server takes


def _cut(text: Any) -> str:
    return str(text).encode("utf-8", "replace")[:_MAX_REASON].decode("utf-8", "ignore").strip()


async def _call(fn: Callable[..., Any], claim: Claim, timeout: Optional[float] = None) -> Any:
    out = fn(claim)
    if inspect.isawaitable(out):
        return await asyncio.wait_for(out, timeout)
    return out


_SETTLE_TIMEOUT = 10.0  # seconds for each try, so that a lost answer leaves time for the next


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # it becomes an HTTPError with the status of the redirect


class _Deadline(urllib.request.HTTPHandler, urllib.request.HTTPSHandler):
    """Ends the connection when the time for the whole exchange is over. The timeout of a
    socket begins anew with each byte, so a slow server could go on for ever."""

    def __init__(self) -> None:
        urllib.request.HTTPSHandler.__init__(self)
        self.over = False
        self._sock: Optional[socket.socket] = None
        self._lock = threading.Lock()

    def cut(self) -> None:
        with self._lock:
            self.over = True
            if self._sock is not None:
                try:
                    socket.socket.shutdown(self._sock, socket.SHUT_RDWR)
                except OSError:
                    pass  # it is closed already

    def _watch(self, kind: Any) -> Any:
        handler = self

        class Connection(kind):
            def connect(self) -> None:
                super().connect()
                with handler._lock:
                    handler._sock = self.sock
                    if handler.over:
                        raise TimeoutError("the time for the request is over")

        return Connection

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._watch(http.client.HTTPConnection), req)

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._watch(http.client.HTTPSConnection), req)


def _loopback(host: Optional[str]) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


class AsyncSeigoClient:
    """Async HTTP client talking directly to `seigo serve` with zero external deps.

    ``token`` is the agent's token. Give a client an operator's token only in a
    program that no agent controls: it can approve calls. A token is not sent in
    clear text to another machine, and not to the target of a redirect.

    ``timeout`` is in seconds. ``do`` follows no redirect at all, and for its requests the
    timeout covers the whole answer. It has to be longer than a claim may wait in line at
    the server."""

    def __init__(self, base_url: str = "http://127.0.0.1:7700", timeout: float = 30.0, token: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        url = urllib.parse.urlsplit(self.base_url)
        if token and url.scheme != "https" and not _loopback(url.hostname):
            raise ValueError("a token needs https:// or a loopback address")
        self._token = token

    def _prepare(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> urllib.request.Request:
        url = f"{self.base_url}/{path.lstrip('/')}"
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        req_headers = {"Accept": "application/json"}
        if raw is not None:
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)

        req = urllib.request.Request(url, data=raw, headers=req_headers, method=method)
        if self._token:
            req.add_unredirected_header("Authorization", f"Bearer {self._token}")
        return req

    def _effect_sync(self, path: str, body: Dict[str, Any], limit: float) -> tuple[int, Dict[str, Any]]:
        """Send a request about an effect. It follows no redirect, because the body may hold
        a claim, and it ends within limit. What is no answer of Seigo is an OSError."""
        req = self._prepare("POST", f"/v1/effects/{path}", body)
        deadline = _Deadline()
        timer = threading.Timer(limit, deadline.cut)
        timer.daemon = True
        timer.start()
        try:
            try:
                resp = urllib.request.build_opener(_NoRedirect, deadline).open(req, timeout=limit)
            except urllib.error.HTTPError as err:
                resp = err
            with resp:
                status = resp.status if resp.status is not None else 0
                if 300 <= status < 400:
                    raise SeigoError("the server answered with a redirect, which is not followed", status=status)
                raw = resp.read()
        except (OSError, http.client.HTTPException) as err:
            if deadline.over:
                raise TimeoutError(f"no answer within {limit:g} s") from err
            raise
        finally:
            timer.cancel()
        if deadline.over:  # a body without a length just looks shorter
            raise TimeoutError(f"no answer within {limit:g} s")
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if not isinstance(parsed, dict):
            raise OSError(f"HTTP {status} without a readable answer")
        return status, parsed

    def _request_sync(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> tuple[int, Dict[str, str], Dict[str, Any]]:
        req = self._prepare(method, path, body, headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status, got = resp.status, dict(resp.headers.items())
                data = resp.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            status, got = err.code, dict(err.headers.items()) if err.headers else {}
            data = err.read().decode("utf-8") if err.fp else ""

        try:
            parsed = json.loads(data) if data.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": data}
        return status, got, parsed

    async def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> tuple[int, Dict[str, Any]]:
        status, _, data = await asyncio.to_thread(self._request_sync, method, path, body, headers)
        return status, data

    async def proxy_post(
        self,
        target: str,
        path: str,
        payload: Dict[str, Any],
        *,
        key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Send one write. ``key`` names it: a retry sends the same key, a second write
        another one. A call without a key is refused, unless the server declares
        ``effect_identity`` for the target. Then a repeat raises ``SeigoError`` with the
        code ``duplicate_call`` and the first answer in ``payload``."""
        headers: Dict[str, str] = {}
        if key:
            headers["X-Seigo-Key"] = key
        status, got, data = await asyncio.to_thread(self._request_sync, "POST", f"/proxy/{target}/{path.lstrip('/')}", payload, headers)
        said = data if isinstance(data, dict) else {"raw": data}
        kind = classify_proxy(status, got, said)
        if kind == "other":
            theirs = from_target(got)
            run_id = header(got, "X-Seigo-Run-Id") or (None if theirs else said.get("run_id"))
            raise SeigoError(f"seigo proxy HTTP {status}: {data}", status=status, run_id=run_id, payload=said, from_target=theirs)
        if kind:
            raise _error(kind, status, said, f"seigo proxy HTTP {status}")
        return data

    async def do(
        self,
        key: str,
        fn: Callable[[Claim], Any],
        probe: Optional[Callable[[Claim], Any]] = None,
        *,
        target: str,
        action: str,
        input: Optional[Dict[str, Any]] = None,
        resource_key: Optional[str] = None,
        search_attributes: Optional[Dict[str, str]] = None,
        callback_url: Optional[str] = None,
    ) -> EffectResult:
        """Carry out an effect once for ``key`` that Seigo cannot send itself: a SQL
        statement, an RPC, a message to a queue. ``target`` needs ``worker: true``.

        ``fn`` runs only under a claim. Any exception but NotApplied means that the
        outcome is unknown. ``fn`` and ``probe`` are functions or coroutine functions;
        only a coroutine is ended at the timeout of the claim. If an earlier attempt
        ended without an outcome, ``probe`` returns a Finding before anything is done
        again. Without it the server decides alone."""
        body: Dict[str, Any] = {"idempotency_key": key, "target": target, "action": action, "input": input or {}}
        for name, value in (("resource_key", resource_key), ("search_attributes", search_attributes), ("callback_url", callback_url)):
            if value:
                body[name] = value
        status, now = await self._effect("prepare", body)
        if now.get("decision") == "uncertain" and probe and not now.get("target_probe"):
            status, now = await self._look(now, probe)
        # The server decides whether an unknown outcome allows another claim.
        if now.get("decision") not in ("claim", "uncertain"):
            return self._effect_end(status, now, True)
        status, got = await self._effect(f"{now['run_id']}/claim", {})
        if status != 200 or not got.get("dispatch_owner"):
            return self._effect_end(status, got, True)
        claim = Claim(got["run_id"], got["operation_key"], got["fence_token"], got["dispatch_generation"], got["timeout_ms"] / 1000)
        failure: Optional[BaseException] = None
        outcome, reason, value = "succeeded", "", None
        try:
            value = await _call(fn, claim, claim.timeout)
        except NotApplied as err:
            failure, outcome, reason = err, "failed", str(err) or "not applied"
        except Exception as err:
            failure, outcome, reason = err, "uncertain", f"{type(err).__name__}: {err}"
        except BaseException as err:  # cancelled or interrupted in the middle of it
            await asyncio.shield(self._settle(got, "uncertain", type(err).__name__, None))
            raise
        try:
            json.dumps(value, allow_nan=False)
            stored = value
        except (TypeError, ValueError):  # it happened, whatever it returned
            stored = None
        status, now = await self._settle(got, outcome, reason, stored)
        if self._known(now) == "uncertain" and "error" not in now and probe and not now.get("target_probe"):
            try:
                status, now = await self._look(now, probe)
            except (OSError, http.client.HTTPException, SeigoError) as err:
                raise UncertainError(f"the finding could not be recorded: {err}", run_id=claim.run_id, payload=now) from failure
        return self._effect_end(status, now, False, failure)

    async def _effect(self, path: str, body: Dict[str, Any], most: float = float("inf")) -> tuple[int, Dict[str, Any]]:
        return await asyncio.to_thread(self._effect_sync, path, body, min(self.timeout or 30.0, most))

    async def _look(self, now: Dict[str, Any], probe: Callable[[Claim], Any]) -> tuple[int, Dict[str, Any]]:
        try:
            found = await _call(probe, Claim(now["run_id"], now["operation_key"]))
        except Exception as err:
            found = Finding("inconclusive", f"the probe failed: {err}")
        body = {"verdict": found.verdict, "reason": _cut(found.reason) or "the probe of the caller", "evidence": found.evidence,
                "observed_after": now["server_time"]}  # the probe began after this answer came
        return await self._effect(f"{now['run_id']}/reconcile", body)

    async def _settle(self, got: Dict[str, Any], outcome: str, reason: str, value: Any) -> tuple[int, Dict[str, Any]]:
        """Send a settlement until the server has it. It takes a repetition for what it is."""
        body = {"dispatch_owner": got["dispatch_owner"], "dispatch_generation": got["dispatch_generation"], "outcome": outcome, "result": value}
        if outcome != "succeeded":
            body["reason"] = _cut(reason) or "no reason was given"
        problem: Any = None
        for attempt in range(4):
            await asyncio.sleep(attempt * attempt * 0.1)
            try:
                status, now = await self._effect(f"{got['run_id']}/settle", body, _SETTLE_TIMEOUT)
            except (OSError, http.client.HTTPException, SeigoError) as err:
                problem = err
                continue
            if status == 413 and body["result"] is not None:  # the outcome counts more than the value
                body["result"] = None
            elif status == 200 and self._known(now) or now.get("error") == "lease_lost":
                return status, now
            elif status != 200 and status < 500 and status != 429:
                problem = now
                break
            problem = now
        raise UncertainError(f"the outcome {outcome} could not be recorded: {problem}", run_id=got["run_id"])

    @staticmethod
    def _known(now: Dict[str, Any]) -> Optional[str]:
        """How an effect ended. Servers before effect_outcome say it in outcome, which in a
        problem is one of the six values of problem.OUTCOMES instead."""
        return now.get("effect_outcome") or now.get("outcome")

    def _effect_end(self, status: int, now: Dict[str, Any], repeated: bool, cause: Optional[BaseException] = None) -> EffectResult:
        outcome, (code, decision, state) = self._known(now), (now.get(k) for k in ("error", "decision", "state"))
        if outcome == "succeeded":
            return EffectResult(now["run_id"], now["state"], now.get("result"), now["receipt"], repeated)
        if outcome in ("failed", "rolled_back"):
            kind, text = EffectFailedError, "the effect did not happen"
        elif outcome == "uncertain":
            kind, text = UncertainError, "the outcome of the effect is unknown"
        elif "approval_required" in (decision, code):
            kind, text = ApprovalRequiredError, "the effect waits for an approval"
        elif decision == "in_flight" or code in ("operation_in_flight", "resource_conflict"):
            kind, text = InFlightError, "another caller holds the effect or its resource"
        elif code == "lease_lost" or state in ("UNCERTAIN", "DISPATCHED"):
            kind, text = UncertainError, "the outcome of the effect is unknown"
        elif code == "circuit_breaker_open":
            kind, text = CircuitBreakerOpenError, "calls to the target are paused"
        elif status == 403:
            kind, text = PolicyDeniedError, "the effect was refused"
        elif outcome == "refused":
            kind, text = RefusedError, "the effect was refused"
        elif outcome == "retry" and status == 503:
            kind, text = CircuitBreakerOpenError, "the server takes no effect now"
        else:
            kind, text = SeigoError, f"effects HTTP {status}"
        detail = now.get("detail") or now.get("reason") or code
        raise kind(f"{text}: {detail}" if detail else text, status=status, run_id=now.get("run_id"), payload=now) from cause

    def guard(self, target: str, path: str, key: Optional[Callable[..., str]] = None):
        """Decorator that sends the payload an async tool returns through Seigo.

        ``key`` gets the arguments of the tool and returns the name of this one write, such
        as an order number. Without it the server has to declare ``effect_identity`` for
        the target, or it refuses the call."""
        def decorator(fn: Callable[..., Awaitable[Dict[str, Any]]]):
            @wraps(fn)
            async def wrapper(*args: Any, **kwargs: Any) -> Dict[str, Any]:
                payload = await fn(*args, **kwargs)
                return await self.proxy_post(target, path, payload, key=key(*args, **kwargs) if key else None)
            return wrapper
        return decorator

    async def health(self, deep: bool = False) -> Dict[str, Any]:
        """Report whether the server answers. ``deep`` adds counts, the circuit
        breaker and secret references, and needs an operator token."""
        status, data = await self._request("GET", "/v1/health?deep=1" if deep else "/v1/health")
        if status != 200:
            raise SeigoError(f"health HTTP {status}: {data}", status=status, payload=data)
        return data

    async def approve(self, run_id: str, actor: str = "sdk-operator") -> Dict[str, Any]:
        status, data = await self._request("POST", f"/v1/runs/{run_id}/approve", {"actor": actor})
        if status >= 400:
            raise SeigoError(f"approve HTTP {status}: {data}", status=status, run_id=run_id, payload=data)
        return data

    async def reconcile(self, run_id: str, disposition: str, reason: str, actor: str = "sdk-operator") -> Dict[str, Any]:
        status, data = await self._request(
            "POST", f"/v1/runs/{run_id}/reconcile",
            {"disposition": disposition, "reason": reason, "actor": actor},
        )
        if status >= 400:
            raise SeigoError(f"reconcile HTTP {status}: {data}", status=status, run_id=run_id, payload=data)
        return data

    async def probe(self, run_id: str) -> Dict[str, Any]:
        status, data = await self._request("POST", f"/v1/runs/{run_id}/probe")
        if status >= 400:
            # That the target could not be asked does not make the run uncertain.
            raise _error(classify(status, data) or "other", status, data, "probe failed", run_id)
        return data

    async def verify_proof(self, run_id: str) -> Dict[str, Any]:
        status, data = await self._request("GET", f"/v1/runs/{run_id}/proof?verify=true")
        if status >= 400:
            raise SeigoError(f"verify proof HTTP {status}: {data}", status=status, run_id=run_id, payload=data)
        return data
