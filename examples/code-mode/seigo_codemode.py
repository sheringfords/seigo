"""Client for code that a model wrote and a sandbox runs. No dependencies.

Give the sandbox network access to the gateway only. It reads its address and
the execution's token from SEIGO_CODEMODE_URL and SEIGO_CODEMODE_TOKEN.
"""
import json
import os
import threading
import time
import urllib.error
import urllib.request


class CallStopped(Exception):
    """The call has no result. `outcome` says why. Do not catch this to go on:
    let the program end. The harness runs it again when the call can finish."""

    def __init__(self, answer):
        self.answer, self.outcome = answer, answer.get("outcome", "refused")
        super().__init__("%s: %s %s" % (self.outcome, answer.get("code", ""), answer.get("detail", "")))


_lock, _seq = threading.Lock(), 0


def _send(request, attempts=5):
    global _seq
    # Calls are numbered in program order, so number them on one thread.
    with _lock:
        _seq += 1
        request["seq"] = _seq
    for attempt in range(attempts):
        req = urllib.request.Request(
            os.environ["SEIGO_CODEMODE_URL"].rstrip("/") + "/v1/call",
            data=json.dumps(request).encode(), method="POST",
            headers={"Authorization": "Bearer " + os.environ["SEIGO_CODEMODE_TOKEN"], "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as resp:
                answer = json.load(resp)
        except urllib.error.HTTPError as err:
            answer = json.load(err)
        except urllib.error.URLError as err:
            answer = {"outcome": "retry", "code": "gateway_unreachable", "detail": str(err.reason)}
        if answer.get("outcome") == "done":
            return answer.get("value")
        if answer.get("outcome") != "retry":
            break
        time.sleep(0.2 * 2 ** attempt)  # the same number again: no second effect
    raise CallStopped(answer)


def tool(target, name, **arguments):
    """Call an MCP tool."""
    return _send({"target": target, "tool": name, "arguments": arguments})


def http(target, method, path, body=None):
    """Send a request to an HTTP target."""
    request = {"target": target, "method": method, "path": path}
    if body is not None:
        request["body"] = body
    return _send(request)
