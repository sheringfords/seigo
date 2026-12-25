"""Run the side effects of a durable workflow (Temporal, Restate, ...) through Seigo.

The engine keeps order, timers and retries. Seigo decides whether an effect may
happen, and knows whether it did. See docs/adapters/workflow-engines.md.
"""
import asyncio
import hashlib
import json
import urllib.error
import urllib.request

COMPLETE, RETRY, WAIT, FAIL = "complete", "retry", "wait", "fail"

_DIRECTIVES = {"done": COMPLETE, "failed": FAIL, "refused": FAIL, "awaiting_approval": WAIT, "uncertain": WAIT}
_SETTLED_CONFLICTS = {"stale_epoch_replay", "epoch_abandoned", "business_intent_replanned",
                      "stored_request_corrupt", "semantic_snapshot_drift", "idempotency_conflict"}
# Refusals that Seigo gives after it looked for a run under the step's key. Any
# other says nothing about earlier attempts, whose effect may have happened.
_ABSENT = {"policy_denied", "missing_operand", "unknown_tool"}


def step_key(engine, namespace, workflow_id, step_id):
    """The idempotency key of a step. Never put an attempt number in a part."""
    h = hashlib.sha256(b"seigo-workflow-v1")
    for part in (engine, namespace, workflow_id, step_id):
        raw = part.encode("utf-8")
        if not 0 < len(raw) <= 1024:
            raise ValueError("engine, namespace, workflow_id and step_id are required, each up to 1024 bytes")
        h.update(len(raw).to_bytes(4, "big") + raw)
    return "wf1_" + h.hexdigest()


def _unframe(status, headers, body):
    """An answer of Seigo's own on /mcp/ is a JSON-RPC response, often with status
    200. X-Seigo-Status, which a target cannot set, has the status it stands for."""
    try:
        status = int(headers.get("X-Seigo-Status") or "")
    except ValueError:
        return status, body
    try:
        part = body["result"]["structuredContent"] if "result" in body else body["error"]["data"]
        envelope = part["seigo"]
        settled = envelope["outcome"] in ("done", "awaiting_approval")
        return status, dict(envelope, error="" if settled else envelope["code"])
    except (KeyError, TypeError):
        return status, body


def classify(status, headers, body):
    """Return (outcome, code). The state header is Seigo's own; the body may be the target's."""
    status, body = _unframe(status, headers, body)
    state = headers.get("X-Seigo-State") or ""
    ok = 200 <= status < 300
    if state in ("REPORTED_SUCCESS", "VERIFIED"):
        return "done", ""
    if state == "FAILED":
        return "failed", ""
    code = body.get("error", "") if isinstance(body, dict) else ""
    code = code if isinstance(code, str) else "rejected"
    if state == "RECONCILED":
        return ("done" if ok else "failed"), code
    if state == "AWAITING_APPROVAL":
        return "awaiting_approval", code
    if state == "UNCERTAIN":
        return "uncertain", code
    if not state and ok:
        return "done", ""
    if (status == 409 and code not in _SETTLED_CONFLICTS) or status in (408, 429) or status >= 500:
        return "retry", code
    return "refused", code


def directive(outcome, code=""):
    """What the engine does next. An uncertain effect waits, and so does a refusal
    that says nothing about earlier attempts: neither fails the step, because an
    engine that compensates would undo or repeat what happened."""
    if outcome == "refused" and code not in _ABSENT:
        return WAIT
    return _DIRECTIVES.get(outcome, RETRY)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # it would carry the token elsewhere


_opener = urllib.request.build_opener(_NoRedirect)


def _send(url, token, key, method, path, body, headers, timeout):
    req = urllib.request.Request(url.rstrip("/") + path, method=method,
                                 data=None if body is None else json.dumps(body).encode("utf-8"))
    for name, value in (headers or {}).items():
        req.add_header(name, value)
    req.add_header("Accept", "application/json, text/event-stream")
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Seigo-Key", key)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        try:
            resp = _opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as err:
            resp = err
        with resp:
            status, got, raw = resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except OSError:
        return {"outcome": "retry", "directive": RETRY, "code": "seigo_unreachable", "run_id": None, "value": None}
    try:
        value = json.loads(raw) if raw.strip() else None
    except ValueError:
        value = raw
    outcome, code = classify(status, got, value)
    return {"outcome": outcome, "directive": directive(outcome, code), "code": code, "run_id": got.get("X-Seigo-Run-Id"), "value": value}


async def run_step(url, token, *, engine, namespace, workflow_id, step_id, target, tool=None, arguments=None,
                   method="POST", path=None, body=None, headers=None, timeout=300.0):
    """Send one step's effect: an MCP tool (tool, arguments) or a request
    (method, path, body). Call it again with the same step until the directive
    is "complete" or "fail"."""
    if (tool is None) == (path is None):
        raise ValueError("give either tool or path")
    key = step_key(engine, namespace, workflow_id, step_id)
    if tool is not None:
        method, path = "POST", "/mcp/" + target
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments or {}}}
    else:
        path = "/proxy/" + target + path
    return await asyncio.to_thread(_send, url, token, key, method, path, body, headers, timeout)
