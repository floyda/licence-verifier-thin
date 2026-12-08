"""The `licence-verify` command line (SPEC.md, section 8.2)."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import sys
import tempfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .licence import Outcome, check
from .strict import MAX_TIME, StrictError, b64url_decode, is_id, is_time, parse_json

READ_LIMIT = 65537
_OPTIONS = ("--file", "--keys", "--device-id", "--now", "--state")
_NOW = re.compile(r"(?:0|[1-9][0-9]*)")


class UsageError(Exception):
    """A usage error: exit status 2, a message on stderr, nothing on stdout."""


@dataclass
class Args:
    file: str
    keys: str
    device_id: str
    now: int | None
    state: str


def parse_args(argv: Sequence[str]) -> Args:
    given: dict[str, str] = {}
    items = list(argv)
    while items:
        item = items.pop(0)
        name, eq, value = item.partition("=")
        if name not in _OPTIONS:
            raise UsageError(f"unexpected argument: {item}")
        if not eq:
            if not items:
                raise UsageError(f"{name} needs a value")
            value = items.pop(0)
        if name in given:
            raise UsageError(f"{name} given twice")
        given[name] = value
    for name in _OPTIONS:
        if name not in given and name != "--now":
            raise UsageError(f"{name} is required")
    device_id = given["--device-id"]
    if not (device_id.isascii() and is_id(device_id)):
        raise UsageError("--device-id is not a valid device ID")
    now = None
    if "--now" in given:
        text = given["--now"]
        if not (text.isascii() and _NOW.fullmatch(text)) or int(text) > MAX_TIME:
            raise UsageError("--now is not a time")
        now = int(text)
    return Args(given["--file"], given["--keys"], device_id, now, given["--state"])


def _read_all(path: str, what: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise UsageError(f"cannot read {what}: {exc}") from exc


def load_keys(path: str) -> dict[str, Ed25519PublicKey]:
    data = _read_all(path, "key set")
    try:
        doc = parse_json(data)
    except StrictError as exc:
        raise UsageError(f"key set is not valid: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {"keys"}:
        raise UsageError("key set must be an object with exactly `keys`")
    entries = doc["keys"]
    if not isinstance(entries, list) or not entries:
        raise UsageError("`keys` must be a non-empty array")
    keys: dict[str, Ed25519PublicKey] = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"kty", "crv", "kid", "x"}:
            raise UsageError("a key must have exactly kty, crv, kid and x")
        if entry["kty"] != "OKP" or entry["crv"] != "Ed25519":
            raise UsageError("a key must be OKP Ed25519")
        kid, x = entry["kid"], entry["x"]
        if not is_id(kid) or kid in keys or not isinstance(x, str):
            raise UsageError("bad or repeated kid")
        try:
            raw = b64url_decode(x)
            if len(raw) != 32:
                raise UsageError("x must decode to 32 bytes")
            keys[kid] = Ed25519PublicKey.from_public_bytes(raw)
        except (StrictError, ValueError) as exc:
            raise UsageError(f"bad key {kid}: {exc}") from exc
    return keys


@contextlib.contextmanager
def _locked(state: str) -> Iterator[None]:
    try:
        fd = os.open(state + ".lock", os.O_RDWR | os.O_CREAT, 0o644)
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
    except StrictError as exc:
        raise UsageError(f"state file is not valid: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {"last_seen"} or not is_time(doc["last_seen"]):
        raise UsageError('state file must be {"last_seen": <time>}')
    return int(doc["last_seen"])


def write_state(path: str, value: int) -> None:
    directory = os.path.dirname(path) or "."
    tmp = None
    try:
        try:
            mode = os.stat(path).st_mode & 0o777
        except FileNotFoundError:
            mode = 0o644
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-", suffix=".tmp")
        with os.fdopen(fd, "wb") as fh:
            fh.write(json.dumps({"last_seen": value}, separators=(",", ":")).encode("ascii"))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        tmp = None
    except OSError as exc:
        raise UsageError(f"cannot save state: {exc}") from exc
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def render(outcome: Outcome) -> bytes:
    valid = outcome.code is None
    doc = {
        "valid": valid,
        "reason": outcome.code,
        "lid": outcome.lid if valid else None,
        "active": list(outcome.active) if valid else [],
    }
    return json.dumps(doc, separators=(",", ":")).encode("ascii") + b"\n"


def run(argv: Sequence[str]) -> tuple[int, bytes]:
    args = parse_args(argv)
    keys = load_keys(args.keys)
    with _locked(args.state):
        last_seen = read_state(args.state)
        try:
            with open(args.file, "rb") as fh:
                data = fh.read(READ_LIMIT)
        except OSError as exc:
            raise UsageError(f"cannot read licence file: {exc}") from exc
        try:
            outcome = check(data, keys, args.device_id, args.now, last_seen)
        except Exception:  # never crash on any content
            outcome = Outcome(code="MALFORMED", clock_checked=False)
        if outcome.clock_checked and args.now is not None:
            new = args.now if last_seen is None else max(last_seen, args.now)
            if new != last_seen:
                write_state(args.state, new)
    return (0 if outcome.code is None else 1), render(outcome)


def main() -> None:
    argv = sys.argv[1:]
    try:
        status, out = run(argv)
    except UsageError as exc:
        sys.stderr.write(f"licence-verify: {exc}\n")
        sys.exit(2)
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    sys.exit(status)
