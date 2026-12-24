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


if __name__ == "__main__":
    main()
