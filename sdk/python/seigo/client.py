"""Zero-dependency native async Python SDK for `seigo serve`."""
from __future__ import annotations

import asyncio
from functools import wraps
import json
import ipaddress
from typing import Any, Awaitable, Callable, Dict, Optional
import urllib.error
import urllib.parse
import urllib.request


class SeigoError(RuntimeError):
    def __init__(self, message: str, *, status: int = 0, run_id: Optional[str] = None, payload: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status = status
        self.run_id = run_id
        self.payload = payload or {}


class UncertainError(SeigoError):
    """Raised when an operation enters UNCERTAIN or blocks blind replay."""


class ApprovalRequiredError(SeigoError):
    """Raised when policy requires human approval before dispatch."""


class PolicyDeniedError(SeigoError):
    """Raised when deterministic policy rules deny the operation."""


class CircuitBreakerOpenError(SeigoError):
    """Raised when circuit breaker or sliding-window rate limit is open."""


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
    clear text to another machine, and not to the target of a redirect."""

    def __init__(self, base_url: str = "http://127.0.0.1:7700", timeout: float = 30.0, token: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        url = urllib.parse.urlsplit(self.base_url)
        if token and url.scheme != "https" and not _loopback(url.hostname):
            raise ValueError("a token needs https:// or a loopback address")
        self._token = token

    def _request_sync(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> tuple[int, Dict[str, Any]]:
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
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = resp.status
                data = resp.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            status = err.code
            data = err.read().decode("utf-8") if err.fp else ""

        try:
            parsed = json.loads(data) if data.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": data}
        return status, parsed

    async def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> tuple[int, Dict[str, Any]]:
        return await asyncio.to_thread(self._request_sync, method, path, body, headers)

    async def proxy_post(
        self,
        target: str,
        path: str,
        payload: Dict[str, Any],
        *,
        key: Optional[str] = None,
    ) -> Dict[str, Any]:
        headers: Dict[str, str] = {}
        if key:
            headers["X-Seigo-Key"] = key
        status, data = await self._request("POST", f"/proxy/{target}/{path.lstrip('/')}", payload, headers)
        run_id = data.get("run_id")

        if status == 202 or data.get("approval_required"):
            raise ApprovalRequiredError(
                data.get("reason") or data.get("message") or "approval required",
                status=status, run_id=run_id, payload=data,
            )
        if status == 403 or data.get("error") == "policy_denied":
            raise PolicyDeniedError(
                data.get("detail") or data.get("message") or data.get("error") or "policy denied",
                status=status, run_id=run_id, payload=data,
            )
        if status == 503 or data.get("error") == "circuit_breaker_open":
            raise CircuitBreakerOpenError(
                data.get("detail") or data.get("message") or data.get("error") or "circuit breaker open",
                status=status, run_id=run_id, payload=data,
            )
        if status in (409, 502) or data.get("state") == "UNCERTAIN" or data.get("blocked_blind_replay"):
            raise UncertainError(
                data.get("detail") or data.get("message") or data.get("error") or "uncertain outcome",
                status=status, run_id=run_id, payload=data,
            )
        if status >= 400:
            raise SeigoError(f"seigo proxy HTTP {status}: {data}", status=status, run_id=run_id, payload=data)
        return data

    def guard(self, target: str, path: str):
        """Decorator middleware that routes an async tool's returned payload through Seigo."""
        def decorator(fn: Callable[..., Awaitable[Dict[str, Any]]]):
            @wraps(fn)
            async def wrapper(*args: Any, **kwargs: Any) -> Dict[str, Any]:
                payload = await fn(*args, **kwargs)
                return await self.proxy_post(target, path, payload)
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
            raise UncertainError(data.get("error") or "probe failed", status=status, run_id=run_id, payload=data)
        return data

    async def verify_proof(self, run_id: str) -> Dict[str, Any]:
        status, data = await self._request("GET", f"/v1/runs/{run_id}/proof?verify=true")
        if status >= 400:
            raise SeigoError(f"verify proof HTTP {status}: {data}", status=status, run_id=run_id, payload=data)
        return data
