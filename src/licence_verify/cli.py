"""licence-verify: offline verification of signed device licences (SPEC.md sections 3, 5, 8.2)."""

from __future__ import annotations

import base64
import binascii
import contextlib
import fcntl
import json
import os
import re
import sys
import tempfile
from collections.abc import Iterator
from typing import Any, NoReturn

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_FILE = 65536
MAX_TIME = 2**53 - 1
MAX_DIGITS = 4300
MAX_DEPTH = 500
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}", re.ASCII)
B64_RE = re.compile(rb"[A-Za-z0-9_-]+")
OPTIONS = ("--file", "--keys", "--device-id", "--now", "--state")


class UsageError(Exception):
    """A problem with the arguments, key set or state file (exit status 2)."""


class Malformed(Exception):
    """JSON text that breaks the strict rules of section 3.7."""


class _BadNumber:
    """A JSON number that is not a plain integer (sign, fraction or exponent)."""


class _SignedInt:
    """A negative integer: an integer, but never a plain one."""


_BAD = _BadNumber()
_NEG = _SignedInt()
_HUGE = 10**30


def _parse_int(text: str) -> Any:
    if len(text) > MAX_DIGITS:
        raise Malformed("very long run of digits")
    if text.startswith("-"):
        return _NEG
    return int(text) if len(text) <= 30 else _HUGE


def _parse_float(text: str) -> Any:
    if len(text) > MAX_DIGITS:
        raise Malformed("very long run of digits")
    return _BAD


def _check_depth(text: str) -> None:
    """Very deep nesting is malformed (section 3.7); a linear scan, outside strings."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise Malformed("nesting too deep")
        elif ch in "]}":
            depth -= 1


def _reject_constant(_name: str) -> NoReturn:
    raise Malformed("non-JSON literal")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise Malformed("duplicate member")
        out[key] = value
    return out


def _no_surrogates(value: Any) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any("\ud800" <= ch <= "\udfff" for ch in item):
                raise Malformed("unpaired surrogate")
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            for key, val in item.items():
                stack.append(key)
                stack.append(val)


def parse_json(data: bytes) -> Any:
    """Strict JSON (RFC 8259) in strict UTF-8; raises Malformed otherwise."""
    try:
        text = data.decode("utf-8")
        _check_depth(text)
        value = json.loads(
            text,
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_pairs,
        )
        _no_surrogates(value)
    except Malformed:
        raise
    except (ValueError, RecursionError, MemoryError) as exc:
        raise Malformed(str(exc)) from exc
    return value


def b64_decode(part: bytes, length: int | None = None) -> bytes | None:
    """Strict base64url: no padding, canonical, non-empty. None if it is not."""
    if not B64_RE.fullmatch(part) or len(part) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(part + b"=" * (-len(part) % 4))
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=") != part:
        return None
    if length is not None and len(raw) != length:
        return None
    return raw


def is_time(value: Any) -> bool:
    return type(value) is int and 0 <= value <= MAX_TIME


def is_name(value: Any) -> bool:
    return isinstance(value, str) and NAME_RE.fullmatch(value) is not None


def load_keys(path: str) -> dict[str, Ed25519PublicKey]:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        doc = parse_json(data)
    except (OSError, Malformed) as exc:
        raise UsageError(f"cannot use key set {path}: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {"keys"}:
        raise UsageError("key set must be an object with exactly one member, keys")
    entries = doc["keys"]
    if not isinstance(entries, list) or not entries:
        raise UsageError("keys must be a non-empty array")
    keys: dict[str, Ed25519PublicKey] = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"kty", "crv", "kid", "x"}:
            raise UsageError("a key must have exactly kty, crv, kid and x")
        if entry["kty"] != "OKP" or entry["crv"] != "Ed25519":
            raise UsageError("a key must be OKP Ed25519")
        kid, x = entry["kid"], entry["x"]
        if not is_name(kid) or not isinstance(x, str) or kid in keys:
            raise UsageError("bad or duplicate kid")
        raw = b64_decode(x.encode("utf-8"), 32) if x.isascii() else None
        if raw is None:
            raise UsageError("x must be base64url of 32 bytes")
        try:
            keys[kid] = Ed25519PublicKey.from_public_bytes(raw)
        except Exception as exc:
            raise UsageError("key cannot be loaded") from exc
    return keys


def read_state(path: str) -> int | None:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise UsageError(f"cannot read state file: {exc}") from exc
    try:
        doc = parse_json(data)
    except Malformed as exc:
        raise UsageError(f"bad state file: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {"last_seen"} or not is_time(doc["last_seen"]):
        raise UsageError('state file must be {"last_seen": time}')
    return int(doc["last_seen"])


def write_state(path: str, value: int) -> None:
    directory = os.path.dirname(path) or "."
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-", suffix=".tmp")
        with os.fdopen(fd, "wb") as fh:
            fh.write(json.dumps({"last_seen": value}, separators=(",", ":")).encode("ascii"))
            fh.flush()
            os.fsync(fh.fileno())
        with contextlib.suppress(OSError):
            os.chmod(tmp, os.stat(path).st_mode & 0o7777)
        os.replace(tmp, path)
        tmp = None
    except OSError as exc:
        raise UsageError(f"cannot save state: {exc}") from exc
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


@contextlib.contextmanager
def state_lock(path: str) -> Iterator[None]:
    try:
        fd = os.open(path + ".lock", os.O_RDWR | os.O_CREAT, 0o644)
    except OSError as exc:
        raise UsageError(f"cannot open lock file: {exc}") from exc
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise UsageError(f"cannot lock state: {exc}") from exc
        yield
    finally:
        os.close(fd)


def parse_args(argv: list[str]) -> dict[str, str]:
    given: dict[str, str] = {}
    i = 0
    while i < len(argv):
        arg = argv[i]
        name, eq, value = arg.partition("=")
        if name not in OPTIONS:
            raise UsageError(f"unknown argument: {arg}")
        if not eq:
            i += 1
            if i >= len(argv):
                raise UsageError(f"{name} needs a value")
            value = argv[i]
        if name in given:
            raise UsageError(f"{name} given twice")
        given[name] = value
        i += 1
    for required in ("--file", "--keys", "--device-id", "--state"):
        if required not in given:
            raise UsageError(f"{required} is required")
    if not is_name(given["--device-id"]):
        raise UsageError("bad --device-id")
    if "--now" in given:
        text = given["--now"]
        if not re.fullmatch(r"(0|[1-9][0-9]{0,15})", text) or int(text) > MAX_TIME:
            raise UsageError("bad --now")
    return given


def read_licence(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(MAX_FILE + 1)
    except OSError as exc:
        raise UsageError(f"cannot read licence file: {exc}") from exc


class Rejected(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def parse_header(part: bytes) -> dict[str, str]:
    raw = b64_decode(part)
    if raw is None or len(part) > 256:
        raise Rejected("MALFORMED")
    try:
        header = parse_json(raw)
    except Malformed:
        raise Rejected("MALFORMED") from None
    if (
        not isinstance(header, dict)
        or set(header) != {"alg", "kid", "typ"}
        or not all(isinstance(v, str) for v in header.values())
        or not is_name(header["kid"])
    ):
        raise Rejected("MALFORMED")
    return header


def validate_payload(payload: dict[str, Any]) -> None:
    """Check 8: the payload follows sections 3.4, 3.7 and 3.8 (windows aside from 12)."""
    bad = Rejected("MALFORMED")
    if set(payload) != {"v", "lid", "dev", "nbf", "exp", "ent"}:
        raise bad
    lid = payload["lid"]
    if not isinstance(lid, str) or not lid.isascii() or b64_decode(lid.encode(), 32) is None:
        raise bad
    if not is_name(payload["dev"]):
        raise bad
    if not is_time(payload["nbf"]) or not is_time(payload["exp"]):
        raise bad
    if payload["exp"] <= payload["nbf"]:
        raise bad
    ents = payload["ent"]
    if not isinstance(ents, list) or len(ents) > 64:
        raise bad
    previous: str | None = None
    for ent in ents:
        if not isinstance(ent, dict) or "name" not in ent or not set(ent) <= {"name", "nbf", "exp"}:
            raise bad
        if not is_name(ent["name"]):
            raise bad
        name: str = ent["name"]
        if previous is not None and name.encode() <= previous.encode():
            raise bad
        previous = name
        if ("nbf" in ent) != ("exp" in ent):
            raise bad
        if "nbf" in ent and (
            not is_time(ent["nbf"]) or not is_time(ent["exp"]) or ent["exp"] <= ent["nbf"]
        ):
            raise bad


def verify(
    data: bytes,
    keys: dict[str, Ed25519PublicKey],
    device_id: str,
    now: int | None,
    last_seen: int | None,
    on_clock: Any,
) -> tuple[str, list[str]]:
    """Run the checks of section 5.2; return (lid, active) or raise Rejected.

    on_clock(now) is called once the clock has been accepted (after check 11).
    """
    if len(data) > MAX_FILE:
        raise Rejected("TOO_LARGE")
    parts = data.split(b".")
    if len(parts) != 3:
        raise Rejected("MALFORMED")
    header = parse_header(parts[0])
    if b64_decode(parts[1]) is None:
        raise Rejected("MALFORMED")
    signature = b64_decode(parts[2], 64)
    if signature is None:
        raise Rejected("MALFORMED")
    if header["alg"] != "Ed25519" or header["typ"] != "licence+jws":
        raise Rejected("BAD_ALG")
    key = keys.get(header["kid"])
    if key is None:
        raise Rejected("UNKNOWN_KEY")
    try:
        key.verify(signature, parts[0] + b"." + parts[1])
    except InvalidSignature:
        raise Rejected("BAD_SIGNATURE") from None
    raw = b64_decode(parts[1])
    assert raw is not None
    try:
        payload = parse_json(raw)
    except Malformed:
        raise Rejected("MALFORMED") from None
    if not isinstance(payload, dict) or type(payload.get("v")) not in (int, _SignedInt):
        raise Rejected("MALFORMED")
    if payload["v"] != 1:
        raise Rejected("UNSUPPORTED_VERSION")
    validate_payload(payload)
    if payload["dev"] != device_id:
        raise Rejected("WRONG_DEVICE")
    if now is None:
        raise Rejected("NO_CLOCK")
    if last_seen is not None and now < last_seen:
        raise Rejected("CLOCK_ROLLBACK")
    on_clock(now)
    nbf, exp = payload["nbf"], payload["exp"]
    ents: list[dict[str, Any]] = payload["ent"]
    for ent in ents:
        if "nbf" in ent and (ent["nbf"] < nbf or ent["exp"] > exp):
            raise Rejected("BAD_ENTITLEMENT_WINDOW")
    if now < nbf:
        raise Rejected("NOT_YET_VALID")
    if now >= exp:
        raise Rejected("EXPIRED")
    active = [e["name"] for e in ents if "nbf" not in e or e["nbf"] <= now < e["exp"]]
    return payload["lid"], active


def emit(result: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def run(argv: list[str]) -> int:
    args = parse_args(argv)
    keys = load_keys(args["--keys"])
    data = read_licence(args["--file"])
    now = int(args["--now"]) if "--now" in args else None
    state_path = args["--state"]
    with state_lock(state_path):
        last_seen = read_state(state_path)

        def on_clock(clock: int) -> None:
            if last_seen is None or clock > last_seen:
                write_state(state_path, clock)

        try:
            lid, active = verify(data, keys, args["--device-id"], now, last_seen, on_clock)
        except Rejected as rej:
            emit({"valid": False, "reason": rej.code, "lid": None, "active": []})
            return 1
        except UsageError:
            raise
        except Exception:
            emit({"valid": False, "reason": "MALFORMED", "lid": None, "active": []})
            return 1
    emit({"valid": True, "reason": None, "lid": lid, "active": active})
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        code = run(sys.argv[1:] if argv is None else argv)
    except UsageError as exc:
        sys.stderr.write(f"licence-verify: {exc}\n")
        code = 2
    sys.exit(code)
