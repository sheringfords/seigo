"""Independent v1 conformance runner; Python stdlib plus OpenSSL 3+ for Ed25519.

This file is an interoperability test, not an alternative production SDK or
cryptographic implementation. Receipt canonicalization intentionally differs
from wire JCS: the existing proof profile preserves JSON number spellings.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import tempfile


def strict_loads(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate member")
            result[key] = value
        return result

    def integer(literal):
        value = int(literal)
        if int(float(value)) != value:
            raise ValueError("inexact integer")
        return value

    value = json.loads(raw, object_pairs_hook=pairs, parse_int=integer,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
    # UTF-16 surrogate pairs are joined by json.loads; lone surrogates fail here.
    def validate(item):
        if isinstance(item, str):
            item.encode("utf-8")
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError("nonfinite")
        elif isinstance(item, list):
            for child in item:
                validate(child)
        elif isinstance(item, dict):
            for key, child in item.items():
                validate(key)
                validate(child)
    validate(value)
    return value


def number(value):
    if value == 0:
        return "0"
    if isinstance(value, int):
        value = float(value)
    text = repr(value).lower()
    mantissa, _, exponent = text.partition("e")
    exp = int(exponent) if exponent else 0
    # Reposition shortest-roundtrip digits using ECMAScript's notation limits.
    negative = mantissa.startswith("-")
    mantissa = mantissa.lstrip("-")
    whole, _, fraction = mantissa.partition(".")
    digits = (whole + fraction).rstrip("0")
    position = len(whole) + exp
    if 1e-6 <= abs(value) < 1e21:
        if position <= 0:
            text = "0." + "0" * -position + digits
        elif position >= len(digits):
            text = digits + "0" * (position - len(digits))
        else:
            text = digits[:position] + "." + digits[position:]
    else:
        exponent = position - 1
        text = digits[0] + (("." + digits[1:]) if len(digits) > 1 else "")
        text += "e" + ("+" if exponent >= 0 else "-") + str(abs(exponent))
    return ("-" if negative else "") + text


def jcs(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(jcs(x) for x in value) + "]"
    return "{" + ",".join(jcs(k) + ":" + jcs(value[k]) for k in
                           sorted(value, key=lambda x: x.encode("utf-16-be"))) + "}"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def key_for(case):
    obj = {"v": 1, "principal": case["principal"].strip(), "target": case["target"].strip()}
    explicit = case["explicit_key"].strip()
    if explicit:
        obj.update(kind="explicit", key=explicit)
        prefix = "sk1x_"
    else:
        args = strict_loads(case["arguments"] or "null")
        if args is None:
            args = {}
        if isinstance(args, dict):
            args.pop("_meta", None)
        obj.update(kind="derived", tool=case["tool"].strip(), arguments=args)
        prefix = "sk1_"
    return prefix + digest(b"seigo.key.v1\0" + jcs(obj).encode())


def uint(raw):
    if not re.fullmatch(r"0|[1-9][0-9]*", raw) or int(raw) > 2**64 - 1:
        raise ValueError("invalid uint64")
    return raw


def parse_fence(raw):
    raw = raw.strip()
    if raw.startswith("ft1."):
        encoded, epoch, version = raw[4:].split(".")
        if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded):
            raise ValueError("invalid base64url")
        decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        if base64.urlsafe_b64encode(decoded).decode().rstrip("=") != encoded:
            raise ValueError("noncanonical base64url")
        resource = decoded.decode("utf-8")
    else:
        resource, epoch, version = raw.rsplit(":", 2)
    if not resource:
        raise ValueError("empty resource")
    return resource, uint(epoch), uint(version)


def proof_bytes(value):
    # These receipt vectors use integer numbers and ASCII object keys. The
    # proof profile sorts UTF-8 keys and does not normalize numeric spellings.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def verify_receipt(receipt, pinned_pem, descriptor):
    der = base64.b64decode("".join(pinned_pem.splitlines()[1:-1]), validate=True)
    # RFC 8410 Ed25519 SubjectPublicKeyInfo, not a key supplied by the bundle.
    assert der[:12] == bytes.fromhex("302a300506032b6570032100") and len(der) == 44
    key_id = "ed25519:" + digest(der[12:])[:16]
    assert receipt["key_id"] == key_id and receipt["public_key_pem"] == pinned_pem
    assert receipt["schema_version"] == "seigo.receipt.v1" and receipt["protocol"] == "seigo.wire.v1"
    assert receipt["finality"] == "terminal" and receipt["run"]["state"] == "VERIFIED"
    assert receipt["descriptor_hash"] == digest(jcs(descriptor).encode())
    assert receipt["event_count"] == len(receipt["events"]) > 0
    with tempfile.TemporaryDirectory(prefix="seigo-vectors-") as directory:
        root = Path(directory)
        (root / "public.pem").write_text(pinned_pem)

        def signature(payload, signature_text):
            sig = base64.b64decode(signature_text, validate=True)
            assert len(sig) == 64 and base64.b64encode(sig).decode() == signature_text
            (root / "signature").write_bytes(sig)
            (root / "digest").write_bytes(payload)
            result = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(root / "public.pem"),
                                     "-rawin", "-in", str(root / "digest"), "-sigfile", str(root / "signature")],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            assert result.returncode == 0, "Ed25519 verification failed (OpenSSL 3+ required)"

        previous = ""
        for index, event in enumerate(receipt["events"], 1):
            assert event["seq"] == index and event["schema_version"] == "1" and event["key_id"] == key_id
            assert event["previous_event_hash"] == previous
            for field in ("run_id", "action_name", "idempotency_key"):
                assert event[field] == receipt["run"][field]
            payload = {k: v for k, v in event.items() if k not in ("event_hash", "signature")}
            event_digest = hashlib.sha256(proof_bytes(payload)).digest()
            assert event_digest.hex() == event["event_hash"]
            signature(event_digest, event["signature"])
            previous = event["event_hash"]
        assert previous == receipt["root_hash"]
        payload = {k: v for k, v in receipt.items() if k not in ("receipt_hash", "signature")}
        receipt_digest = hashlib.sha256(b"seigo.receipt.v1\0" + proof_bytes(payload)).digest()
        assert receipt_digest.hex() == receipt["receipt_hash"]
        signature(receipt_digest, receipt["signature"])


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
        key = key_for(case)
        assert key == case["canonical_key"]
        assert "seigo-" + digest(b"seigo.downstream.v1\0" + key.encode())[:40] == case["downstream_key"]
    for case in vectors["fence_tokens"]:
        want = case["resource_key"], case["epoch"], case["version"]
        encoded = "ft1." + base64.urlsafe_b64encode(want[0].encode()).decode().rstrip("=") + "." + want[1] + "." + want[2]
        assert encoded == case["encoded"]
        assert ":".join(want) == case["legacy"]
        assert parse_fence(encoded) == want and parse_fence(case["legacy"]) == want
    for raw in vectors["fence_invalid"]:
        try:
            parse_fence(raw)
        except (ValueError, UnicodeError):
            continue
        raise AssertionError("accepted invalid fence")
    case = vectors["receipt"]
    verify_receipt(case["bundle"], case["trusted_public_key_pem"], case["descriptor"])
    for field in ("signature", "event"):
        bad = copy.deepcopy(case["bundle"])
        if field == "signature":
            bad["signature"] = "AAAA"
        else:
            bad["events"][0]["summary"] = "tampered"
        try:
            verify_receipt(bad, case["trusted_public_key_pem"], case["descriptor"])
        except AssertionError:
            continue
        raise AssertionError("accepted tampered receipt")
    print("PASS seigo.conformance.v1: JCS, namespaced keys, downstream keys, fences, pinned Ed25519 receipt and tamper rejection")


if __name__ == "__main__":
    main()
