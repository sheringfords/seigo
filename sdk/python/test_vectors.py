"""Conformance tests for the actual public Python SDK functions."""
import copy
import json
import subprocess
import sys
from pathlib import Path
from seigo import (canonical_key, downstream_idempotency_key, encode_fence_token,
                   parse_fence_token, jcs, strict_loads, verify_receipt)


def main():
    vectors = strict_loads((Path(__file__).resolve().parents[2] / "protocol/vectors/v1/vectors.json").read_text())
    assert vectors["schema"] == "seigo.conformance.v1"
    for case in vectors["jcs"]:
        assert jcs(strict_loads(case["input"])) == case["canonical"]
    for raw in vectors["jcs_invalid"]:
        try:
            jcs(strict_loads(raw))
        except (ValueError, OverflowError, UnicodeError):
            continue
        raise AssertionError("accepted invalid JCS")
    for case in vectors["canonical_keys"]:
        key = canonical_key(**{k: case[k] for k in ("principal", "target", "tool", "arguments", "explicit_key")})
        assert key == case["canonical_key"]
        assert downstream_idempotency_key(key) == case["downstream_key"]
    for case in vectors["fence_tokens"]:
        want = case["resource_key"], case["epoch"], case["version"]
        encoded = encode_fence_token(*want)
        assert encoded == case["encoded"]
        assert ":".join(want) == case["legacy"]
        assert parse_fence_token(encoded) == want and parse_fence_token(case["legacy"]) == want
    for raw in vectors["fence_invalid"]:
        try:
            parse_fence_token(raw)
        except (ValueError, UnicodeError):
            continue
        raise AssertionError("accepted invalid fence")
    case = vectors["receipt"]
    verify_receipt(case["bundle"], case["trusted_public_key_pem"], case["descriptor"])
    raw = json.dumps(case["bundle"])
    assert verify_receipt(raw, case["trusted_public_key_pem"], case["descriptor"]) is True
    try:
        verify_receipt(raw.replace('"seq": 1,', '"seq": 1.0,'), case["trusted_public_key_pem"], case["descriptor"])
    except ValueError:
        pass
    else:
        raise AssertionError("accepted re-spelled signed number")
    check = subprocess.run([sys.executable, "-O", "-c", "from seigo import verify_receipt; verify_receipt({}, '', {})"],
                           cwd=Path(__file__).parent, capture_output=True, check=False)
    assert check.returncode != 0, "optimized Python bypassed SDK receipt validation"
    for field in ("signature", "event", "run", "descriptor", "key"):
        bad = copy.deepcopy(case["bundle"])
        if field == "signature":
            bad["signature"] = "AAAA"
        elif field == "event":
            bad["events"][0]["summary"] = "tampered"
        elif field == "run":
            bad["run"]["run_id"] = "another-run"
        elif field == "descriptor":
            bad["descriptor_hash"] = "0" * 64
        else:
            bad["key_id"] = "ed25519:0000000000000000"
        try:
            verify_receipt(bad, case["trusted_public_key_pem"], case["descriptor"])
        except ValueError:
            continue
        raise AssertionError("accepted tampered receipt")
    events = vectors["receipt_events"]
    for case in events["cases"]:
        try:
            accepted = verify_receipt(json.dumps(case["bundle"]), events["trusted_public_key_pem"], events["descriptor"])
        except ValueError:
            accepted = False
        assert accepted is case["accept"], "event schemas: " + case["name"]
    assert len(events["cases"]) == 7
    print("PASS seigo.conformance.v1: JCS, namespaced keys, downstream keys, fences, pinned Ed25519 receipt and tamper rejection")
    profile_vectors()
    workflow_vectors()


def profile_vectors():
    """seigo.profile.v1: acceptance, canonical form and key agree with Go and TS."""
    profile = strict_loads((Path(__file__).resolve().parents[2] / "protocol/vectors/v1/profile.json").read_text())
    assert profile["schema"] == "seigo.profile.v1"
    for case in profile["cases"]:
        label = case["class"] + "/" + case["name"]
        try:
            canon = jcs(strict_loads(case["arguments"]))
            key = canonical_key(profile["principal"], profile["target"], profile["tool"], case["arguments"])
        except (ValueError, OverflowError, UnicodeError) as exc:
            assert not case["accept"], label + ": rejected: " + str(exc)
            continue
        assert case["accept"], label + ": accepted a profile-invalid value"
        assert canon == case["canonical"], label + ": canonical " + canon
        assert key == case["canonical_key"], label + ": key " + key
    print("PASS seigo.profile.v1 (Python): %d cases" % len(profile["cases"]))



def workflow_vectors():
    """seigo.adapters.workflow.v1: step keys and answers agree with Go and TS."""
    from seigo.workflow import classify, directive, step_key
    vectors = json.loads((Path(__file__).resolve().parents[2] / "protocol/vectors/adapters/workflow.json").read_text())
    names = ("engine", "namespace", "workflow_id", "step_id")
    for case in vectors["keys"]:
        assert step_key(*(case[n] for n in names)) == case["key"], case
    for case in vectors["invalid"]:
        try:
            step_key(*(case[n] for n in names))
        except ValueError:
            continue
        raise AssertionError("accepted an incomplete step")
    for case in vectors["answers"]:
        outcome, code = classify(case["status"], case["headers"], case["body"])
        assert (outcome, directive(outcome, code)) == (case["outcome"], case["directive"]), case["name"]
    print("PASS seigo.adapters.workflow.v1 (Python): %d keys, %d answers" % (len(vectors["keys"]), len(vectors["answers"])))

def problem_vectors():
    """seigo.problems.v1: what a call is told, and the exception that it becomes."""
    import asyncio
    from seigo import AsyncSeigoClient, SeigoError, UncertainError
    from seigo.client import _KINDS
    vectors = json.loads((Path(__file__).resolve().parents[2] / "protocol/vectors/problems.json").read_text())
    kinds = set()
    for case in vectors["answers"]:
        client = AsyncSeigoClient()
        client._request_sync = lambda *args, case=case: (case["status"], case["headers"], case["body"])
        kinds.add(case["kind"])
        try:
            got = asyncio.run(client.proxy_post("api", "pay", {}))
        except SeigoError as err:
            assert case["kind"] and type(err) is _KINDS[case["kind"]], (case["name"], repr(err))
            own = "X-Seigo-Status" in case["headers"]
            said = (err.code, err.outcome, err.retryable)
            theirs = case["headers"].get("X-Seigo-Answered-By") == "target"
            assert own != theirs and err.from_target == theirs, case["name"]
            assert err.run_id == (case["headers"] if theirs else case["body"]).get("X-Seigo-Run-Id" if theirs else "run_id"), (case["name"], err.run_id)
            assert not theirs or said + (err.retry_after,) == ("", "", False, 0), (case["name"], said)
            assert not own or said == (case["body"]["code"], case["body"]["outcome"], case["body"].get("retryable") is True), (case["name"], said)
        else:
            assert not case["kind"] and got == case["body"], case["name"]
    assert kinds == {"", "approval", "uncertain", "in_flight", "circuit", "denied", "refused", "failed", "other"}, kinds
    # An error with a new code, an older server, and a proxy in front of the server.
    for status, headers, body, kind in (
        (500, {"X-Seigo-Status": "500"}, {"code": "new", "outcome": "uncertain"}, "uncertain"),
        (409, {}, {"error": "operation_in_flight"}, "in_flight"), (409, {}, {"error": "uncertain_outcome"}, "uncertain"),
        (409, {}, {"error": "idempotency_conflict"}, "other"), (502, {}, {"raw": "<html>"}, "uncertain"), (504, {}, {}, "uncertain"),
        (409, {"x-seigo-state": "FAILED"}, {"code": "uncertain_outcome"}, "other"), (200, {"X-Seigo-State": "VERIFIED"}, {"state": "UNCERTAIN"}, ""),
        (409, {"X-Seigo-State": "FAILED"}, {"error": "operation_failed", "run_id": "run_1", "outcome": "failed"}, "other"),
        (403, {"X-Seigo-State": "FAILED"}, {"error": "access_denied", "run_id": "provider-1"}, "other"),
        (200, {"X-Seigo-State": "REPORTED_SUCCESS"}, {"error": "provider_note", "run_id": "provider-1", "state": "UNCERTAIN"}, ""),
        (200, {"x-seigo-answered-by": "target"}, {"state": "UNCERTAIN"}, ""), (502, {"X-Seigo-Answered-By": "target"}, {}, "other"),
        (202, {"X-Seigo-State": "AWAITING_APPROVAL"}, {"approval_required": True}, "approval"),
    ):
        from seigo.problem import classify_proxy
        assert classify_proxy(status, headers, body) == kind, (status, headers, body)
    # Only what may have happened is uncertain, also when a run cannot be probed.
    for status, body, kind in ((404, {"code": "not_found", "outcome": "refused"}, False), (500, {"code": "server_error", "outcome": "retry"}, False),
                               (409, {"state": "UNCERTAIN"}, True)):
        client = AsyncSeigoClient()
        client._request_sync = lambda *args, status=status, body=body: (status, {}, body)
        try:
            asyncio.run(client.probe("run_1"))
            raise AssertionError("no error")
        except SeigoError as err:
            assert isinstance(err, UncertainError) == kind and err.run_id == "run_1", (status, body, err)
    for case in vectors["effects"]:
        try:
            AsyncSeigoClient()._effect_end(case["status"], case["body"], True)
            kind = ""
        except SeigoError as err:
            kind = next(k for k, v in _KINDS.items() if type(err) is v)
            assert case["status"] < 400 or (err.code, err.outcome) == (case["body"]["code"], case["body"]["outcome"]), case["name"]
        assert kind == case["kind"], (case["name"], kind)
    print("PASS seigo.problems.v1 (Python): %d answers" % len(vectors["answers"] + vectors["effects"]))


if __name__ == "__main__":
    main()
    problem_vectors()
