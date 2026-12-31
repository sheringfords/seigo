"""Seigo v1 protocol helpers.

JCS accepts JSON values; use strict_loads for wire JSON. Receipt verification
requires a caller-pinned Ed25519 PEM key and OpenSSL 3+ on PATH. It verifies
Seigo's signed observations, not the truth of external effects.
"""
from __future__ import annotations

import base64
from decimal import Decimal
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import tempfile


_FOLD = {ord(c): c.lower() for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}
_FOLD.update({0x212A: "k", 0x017F: "s"})


def fold_key(key):
    """seigo.profile.v1 key fold: ASCII case, KELVIN SIGN to k, LONG S to s."""
    return key.translate(_FOLD)


def _pairs(items):
    result = {}
    folded = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate member")
        if fold_key(key) in folded:
            raise ValueError("members differ only in case")
        folded[fold_key(key)] = key
        result[key] = value
    return result


def _exact(literal):
    """Refuse a number from 2^53 on that is not the shortest form of its double.

    Doubles are further apart than integers there, so 9007199254740993, also when
    spelled 9007199254740993.0 or 9007199254740993e0, would become a neighbour.
    """
    value = float(literal)
    if math.isfinite(value) and abs(value) >= 2**53 and Decimal(literal) != Decimal(repr(value)):
        raise ValueError("inexact number")
    return value


def strict_loads(raw):
    """Parse unambiguous wire JSON without losing integer precision."""
    def integer(literal):
        _exact(literal)
        return int(literal)

    value = json.loads(raw, object_pairs_hook=_pairs, parse_int=integer, parse_float=_exact,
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


def jcs(value, _depth=0):
    """Return RFC 8785 canonical JSON for a JSON-compatible value."""
    if _depth > 128:
        raise ValueError("JSON nesting exceeds 128")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise ValueError("nonfinite JSON number")
        if isinstance(value, int):
            _exact(str(value))
        return number(value)
    if isinstance(value, str):
        value.encode("utf-8")
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(jcs(x, _depth + 1) for x in value) + "]"
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        raise ValueError("expected a JSON value with string object keys")
    return "{" + ",".join(jcs(k) + ":" + jcs(value[k], _depth + 1) for k in
                           sorted(value, key=lambda x: x.encode("utf-16-be"))) + "}"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical_key(principal, target, tool="", arguments=None, explicit_key=""):
    """Derive a namespaced key; arguments may be raw JSON or a JSON value."""
    if not principal.strip() or not target.strip():
        raise ValueError("principal and target required")
    obj = {"v": 1, "principal": principal.strip(), "target": target.strip()}
    explicit = explicit_key.strip()
    if explicit:
        obj.update(kind="explicit", key=explicit)
        prefix = "sk1x_"
    else:
        if not tool.strip():
            raise ValueError("tool required for a derived key")
        args = strict_loads(arguments or "null") if isinstance(arguments, (str, bytes)) else arguments
        if args is None:
            args = {}
        if isinstance(args, dict):
            args = {k: v for k, v in args.items() if k != "_meta"}
        obj.update(kind="derived", tool=tool.strip(), arguments=args)
        prefix = "sk1_"
    return prefix + digest(b"seigo.key.v1\0" + jcs(obj).encode())


def uint(raw):
    if not re.fullmatch(r"0|[1-9][0-9]*", raw) or int(raw) > 2**64 - 1:
        raise ValueError("invalid uint64")
    return raw


def parse_fence_token_parts(raw):
    raw = raw.strip()
    sig = None
    if raw.startswith("ft2."):
        parts = raw[4:].split(".")
        if len(parts) != 4:
            raise ValueError("invalid ft2 fence")
        encoded, epoch, version, sig_enc = parts
        if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded):
            raise ValueError("invalid base64url")
        decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        if base64.urlsafe_b64encode(decoded).decode().rstrip("=") != encoded:
            raise ValueError("noncanonical base64url")
        resource = decoded.decode("utf-8")
        if not re.fullmatch(r"[A-Za-z0-9_-]+", sig_enc):
            raise ValueError("invalid signature base64url")
        sig = base64.urlsafe_b64decode(sig_enc + "=" * (-len(sig_enc) % 4))
        if len(sig) != 64 or base64.urlsafe_b64encode(sig).decode().rstrip("=") != sig_enc:
            raise ValueError("noncanonical signature")
    elif raw.startswith("ft1."):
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
    return resource, uint(epoch), uint(version), sig


def parse_fence_token(raw):
    resource, epoch, version, _ = parse_fence_token_parts(raw)
    return resource, epoch, version


class _ReceiptNumber(Decimal):
    def __new__(cls, literal):
        value = super().__new__(cls, literal)
        value.literal = literal
        return value


def _proof_json(value, depth=0):
    # Proof JSON uses UTF-8 key order and the original number spellings.
    if depth > 128:
        raise ValueError("receipt nesting exceeds 128")
    if isinstance(value, _ReceiptNumber):
        return value.literal
    if isinstance(value, list):
        return "[" + ",".join(_proof_json(v, depth + 1) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(_proof_json(k) + ":" + _proof_json(value[k], depth + 1) for k in sorted(value)) + "}"
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def proof_bytes(value):
    return _proof_json(value).encode("utf-8")


# Domain in front of an event's digest, by event schema version. Version "1",
# from before v1.0, has none.
_EVENT_DOMAINS = {"1": b"", "2": b"seigo.event.v1\0"}


def verify_receipt(receipt, pinned_pem, descriptor):
    """Return True or raise ValueError after verifying a pinned-key receipt.

    Pass original JSON bytes/text to preserve signed number spellings. Decoded
    JSON values are accepted when their numbers retain the original spellings.
    OpenSSL 3+ on PATH supplies Ed25519 verification.
    """
    try:
        if isinstance(receipt, (str, bytes)):
            receipt = json.loads(receipt, object_pairs_hook=_pairs,
                                 parse_int=_ReceiptNumber, parse_float=_ReceiptNumber,
                                 parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
        return _verify_receipt(receipt, pinned_pem, descriptor)
    except (KeyError, AttributeError, TypeError, ValueError, OverflowError, RecursionError, OSError, subprocess.SubprocessError):
        raise ValueError("receipt verification failed (OpenSSL 3+ required)") from None


def _verify_receipt(receipt, pinned_pem, descriptor):
    der = base64.b64decode("".join(pinned_pem.splitlines()[1:-1]), validate=True)
    # RFC 8410 Ed25519 SubjectPublicKeyInfo, not a key supplied by the bundle.
    if not (der[:12] == bytes.fromhex("302a300506032b6570032100") and len(der) == 44):
        raise ValueError("receipt verification failed")
    key_id = "ed25519:" + digest(der[12:])[:16]
    if not (receipt["key_id"] == key_id):
        raise ValueError("receipt verification failed")
    if not (receipt["schema_version"] == "seigo.receipt.v1" and receipt["protocol"] == "seigo.wire.v1"):
        raise ValueError("receipt verification failed")
    embedded = receipt.get("public_key_pem")
    if embedded:
        embedded_der = base64.b64decode("".join(embedded.splitlines()[1:-1]), validate=True)
        if embedded_der != der:
            raise ValueError("embedded key mismatch")
    if not receipt["run"]["run_id"].strip():
        raise ValueError("missing run identity")
    terminal = receipt["run"]["state"] in {"VERIFIED", "REPORTED_SUCCESS", "FAILED", "RECONCILED"}
    if not (receipt["finality"] == ("terminal" if terminal else "non_terminal")):
        raise ValueError("receipt verification failed")
    if not (receipt["descriptor_hash"] == digest(jcs(descriptor).encode())):
        raise ValueError("receipt verification failed")
    if not (receipt["event_count"] == len(receipt["events"]) > 0):
        raise ValueError("receipt verification failed")
    if receipt["effect_class"] not in {"unknown", "read_only", "idempotent", "compensatable", "pivot"}:
        raise ValueError("unknown effect class")
    with tempfile.TemporaryDirectory(prefix="seigo-receipt-") as directory:
        root = Path(directory)
        (root / "public.pem").write_text(pinned_pem)

        def signature(payload, signature_text):
            sig = base64.b64decode(signature_text, validate=True)
            if not (len(sig) == 64 and base64.b64encode(sig).decode() == signature_text):
                raise ValueError("receipt verification failed")
            (root / "signature").write_bytes(sig)
            (root / "digest").write_bytes(payload)
            result = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(root / "public.pem"),
                                     "-rawin", "-in", str(root / "digest"), "-sigfile", str(root / "signature")],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=10)
            if not (result.returncode == 0):
                raise ValueError("receipt verification failed")

        previous, schema = "", ""
        for index, event in enumerate(receipt["events"], 1):
            if not (event["seq"] == index and event["schema_version"] in _EVENT_DOMAINS and event["key_id"] == key_id):
                raise ValueError("receipt verification failed")
            # A run open during an upgrade has old events, then new ones only.
            if schema == "2" and event["schema_version"] != "2":
                raise ValueError("receipt verification failed")
            schema = event["schema_version"]
            if not (event["previous_event_hash"] == previous):
                raise ValueError("receipt verification failed")
            for field in ("run_id", "action_name", "idempotency_key"):
                if not (event[field] == receipt["run"][field]):
                    raise ValueError("receipt verification failed")
            payload = {k: v for k, v in event.items() if k not in ("event_hash", "signature")}
            event_digest = hashlib.sha256(_EVENT_DOMAINS[schema] + proof_bytes(payload)).digest()
            if not (event_digest.hex() == event["event_hash"]):
                raise ValueError("receipt verification failed")
            signature(event_digest, event["signature"])
            previous = event["event_hash"]
        if not (previous == receipt["root_hash"]):
            raise ValueError("receipt verification failed")
        payload = {k: v for k, v in receipt.items() if k not in ("receipt_hash", "signature")}
        receipt_digest = hashlib.sha256(b"seigo.receipt.v1\0" + proof_bytes(payload)).digest()
        if not (receipt_digest.hex() == receipt["receipt_hash"]):
            raise ValueError("receipt verification failed")
        signature(receipt_digest, receipt["signature"])
    return True


def downstream_idempotency_key(canonical):
    """Derive the opaque key sent downstream from a namespaced canonical key."""
    return "seigo-" + digest(b"seigo.downstream.v1\0" + canonical.encode())[:40]


def encode_fence_token(resource_key, epoch, version):
    """Encode a v1 fence, retaining the full uint64 range as decimal strings."""
    if not resource_key:
        raise ValueError("empty resource")
    encoded = base64.urlsafe_b64encode(resource_key.encode("utf-8")).decode().rstrip("=")
    return "ft1." + encoded + "." + uint(str(epoch)) + "." + uint(str(version))
