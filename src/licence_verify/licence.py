"""Checking a licence file (SPEC.md, section 5.2)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .strict import Number, StrictError, b64url_decode, is_id, is_time, parse_json

MAX_FILE = 65536
MAX_HEADER_PART = 256
MAX_ENTITLEMENTS = 64
SUPPORTED_VERSIONS = (1,)
_FILE_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")


class Reject(Exception):
    """A check failed; `code` is its reason code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class Outcome:
    """What a run found. `clock_checked` is true once the clock was used (check 11)."""

    code: str | None = None
    lid: str | None = None
    active: tuple[str, ...] = ()
    clock_checked: bool = False


def _parse_header(part: str) -> dict[str, Any]:
    if len(part) > MAX_HEADER_PART:
        raise Reject("MALFORMED")
    try:
        header = parse_json(b64url_decode(part))
    except StrictError:
        raise Reject("MALFORMED") from None
    if not isinstance(header, dict) or set(header) != {"alg", "kid", "typ"}:
        raise Reject("MALFORMED")
    if not all(isinstance(v, str) for v in header.values()) or not is_id(header["kid"]):
        raise Reject("MALFORMED")
    return header


def _entitlements(ent: Any) -> list[tuple[str, tuple[int, int] | None]]:
    if not isinstance(ent, list) or len(ent) > MAX_ENTITLEMENTS:
        raise Reject("MALFORMED")
    out: list[tuple[str, tuple[int, int] | None]] = []
    for item in ent:
        if not isinstance(item, dict) or "name" not in item:
            raise Reject("MALFORMED")
        keys = set(item)
        if keys not in ({"name"}, {"name", "nbf", "exp"}) or not is_id(item["name"]):
            raise Reject("MALFORMED")
        window = None
        if "nbf" in item:
            if not (is_time(item["nbf"]) and is_time(item["exp"]) and item["exp"] > item["nbf"]):
                raise Reject("MALFORMED")
            window = (int(item["nbf"]), int(item["exp"]))
        out.append((item["name"], window))
    names = [n.encode() for n, _ in out]
    if any(a >= b for a, b in zip(names, names[1:], strict=False)):
        raise Reject("MALFORMED")
    return out


def check(
    data: bytes,
    keys: Mapping[str, Ed25519PublicKey],
    device_id: str,
    now: int | None,
    last_seen: int | None,
) -> Outcome:
    """Run checks 1 to 14 in order; the outcome says which one failed first."""
    outcome = Outcome()
    try:
        _run(data, keys, device_id, now, last_seen, outcome)
    except Reject as rej:
        outcome.code = rej.code
        outcome.lid = None
        outcome.active = ()
    return outcome


def _run(
    data: bytes,
    keys: Mapping[str, Ed25519PublicKey],
    device_id: str,
    now: int | None,
    last_seen: int | None,
    outcome: Outcome,
) -> None:
    # 1
    if len(data) > MAX_FILE:
        raise Reject("TOO_LARGE")
    # 2
    if any(b not in _FILE_CHARS for b in data):
        raise Reject("MALFORMED")
    parts = data.decode("ascii").split(".")
    if len(parts) != 3 or not all(parts):
        raise Reject("MALFORMED")
    header = _parse_header(parts[0])
    try:
        b64url_decode(parts[1])
        signature = b64url_decode(parts[2])
    except StrictError:
        raise Reject("MALFORMED") from None
    if len(signature) != 64:
        raise Reject("MALFORMED")
    # 3
    if header["alg"] != "Ed25519" or header["typ"] != "licence+jws":
        raise Reject("BAD_ALG")
    # 4
    key = keys.get(header["kid"])
    if key is None:
        raise Reject("UNKNOWN_KEY")
    # 5
    try:
        key.verify(signature, (parts[0] + "." + parts[1]).encode("ascii"))
    except InvalidSignature:
        raise Reject("BAD_SIGNATURE") from None
    # 6
    try:
        payload = parse_json(b64url_decode(parts[1]))
    except StrictError:
        raise Reject("MALFORMED") from None
    if not isinstance(payload, dict):
        raise Reject("MALFORMED")
    version = payload.get("v")
    if isinstance(version, Number) and version.integral:
        if version.value in SUPPORTED_VERSIONS:
            raise Reject("MALFORMED")  # a supported version, but not a plain integer
        version = -1
    elif not isinstance(version, int) or isinstance(version, bool):
        raise Reject("MALFORMED")
    # 7
    if version not in SUPPORTED_VERSIONS:
        raise Reject("UNSUPPORTED_VERSION")
    # 8
    if set(payload) != {"v", "lid", "dev", "nbf", "exp", "ent"}:
        raise Reject("MALFORMED")
    lid, dev = payload["lid"], payload["dev"]
    if not isinstance(lid, str) or len(lid) != 43:
        raise Reject("MALFORMED")
    try:
        if len(b64url_decode(lid)) != 32:
            raise Reject("MALFORMED")
    except StrictError:
        raise Reject("MALFORMED") from None
    if not is_id(dev) or not is_time(payload["nbf"]) or not is_time(payload["exp"]):
        raise Reject("MALFORMED")
    nbf, exp = int(payload["nbf"]), int(payload["exp"])
    if exp <= nbf:
        raise Reject("MALFORMED")
    ents = _entitlements(payload["ent"])
    # 9
    if dev != device_id:
        raise Reject("WRONG_DEVICE")
    # 10
    if now is None:
        raise Reject("NO_CLOCK")
    outcome.clock_checked = True
    # 11
    if last_seen is not None and now < last_seen:
        raise Reject("CLOCK_ROLLBACK")
    # 12
    if any(w is not None and (w[0] < nbf or w[1] > exp) for _, w in ents):
        raise Reject("BAD_ENTITLEMENT_WINDOW")
    # 13
    if now < nbf:
        raise Reject("NOT_YET_VALID")
    # 14
    if now >= exp:
        raise Reject("EXPIRED")
    outcome.lid = lid
    outcome.active = tuple(n for n, w in ents if w is None or w[0] <= now < w[1])
