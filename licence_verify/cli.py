"""The licence-verify command (SPEC.md section 8.2).

Exit status 0 when the licence is valid, 1 when it is rejected, 2 for a usage error. A usage error prints a
message on stderr and nothing on stdout.
"""

import fcntl
import json
import os
import sys
import tempfile

from licence_verify.verify import MAX_FILE_BYTES, UsageError, check_licence, load_keys, read_last_seen
from licence_verify.wire import MAX_TIME, is_id, is_plain_text

OPTIONS = ("--file", "--keys", "--device-id", "--now", "--state")
REQUIRED = ("--file", "--keys", "--device-id", "--state")


def main(argv):
    try:
        return _run(argv)
    except (UsageError, OSError) as error:
        sys.stderr.write(f"licence-verify: {error}\n")
        return 2
    except Exception as error:
        # Last resort: no check may end the program with an unhandled error (AC-08), so a bug is a usage error.
        sys.stderr.write(f"licence-verify: internal error: {error!r}\n")
        return 2


def _run(argv):
    options = _parse_args(argv)
    keys = load_keys(_read(options["--keys"]))
    now = options.get("--now")
    device_id = options["--device-id"]
    state_path = options["--state"]

    lock_fd = _lock(state_path)
    try:
        last_seen = _read_state(state_path)
        licence = _read_licence(options["--file"])
        verdict = check_licence(licence, keys, device_id, now, last_seen)
        if verdict.clock_accepted:
            new_last_seen = now if last_seen is None else max(last_seen, now)
            if new_last_seen != last_seen:
                _write_state(state_path, new_last_seen)
    finally:
        os.close(lock_fd)

    result = {"valid": verdict.valid, "reason": verdict.reason, "lid": verdict.lid, "active": verdict.active}
    sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
    return 0 if verdict.valid else 1


def _parse_args(argv):
    values = {}
    index = 0
    while index < len(argv):
        name = argv[index]
        if name not in OPTIONS or name in values or index + 1 >= len(argv):
            raise UsageError(f"bad arguments near {name!r}")
        values[name] = argv[index + 1]
        index += 2
    for name in REQUIRED:
        if name not in values:
            raise UsageError(f"missing {name}")
    if not is_id(values["--device-id"]):
        raise UsageError("--device-id breaks the value rules")
    if "--now" in values:
        values["--now"] = _clock(values["--now"])
    return values


def _clock(text):
    # Checked as text first, so a very long run of digits is refused without converting it.
    if not is_plain_text(text) or len(text) > len(str(MAX_TIME)) or int(text) > MAX_TIME:
        raise UsageError("--now must be a plain integer from 0 to 9007199254740991")
    return int(text)


def _read(path):
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as error:
        raise UsageError(f"cannot read {path}: {error.strerror}") from error


def _read_licence(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise UsageError(f"cannot read {path}: {error.strerror}") from error


def _lock(state_path):
    """Take the exclusive lock on <state>.lock, held until the state is written and the result is decided."""
    try:
        fd = os.open(state_path + ".lock", os.O_RDWR | os.O_CREAT, 0o644)
    except OSError as error:
        raise UsageError(f"cannot open the state lock: {error.strerror}") from error
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
    except OSError as error:
        os.close(fd)
        raise UsageError(f"cannot lock the state: {error.strerror}") from error
    return fd


def _read_state(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise UsageError(f"cannot read {path}: {error.strerror}") from error
    return read_last_seen(data)


def _write_state(path, value):
    """Replace the state file in one step: write a temporary file beside it, then rename it over the old one."""
    directory = os.path.dirname(os.path.abspath(path))
    try:
        fd, temporary = tempfile.mkstemp(dir=directory, prefix=os.path.basename(path) + ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(json.dumps({"last_seen": value}, separators=(",", ":")).encode("ascii"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            _remove_quietly(temporary)
            raise
    except OSError as error:
        raise UsageError(f"cannot save {path}: {error.strerror}") from error


def _remove_quietly(path):
    try:
        os.unlink(path)
    except OSError:
        pass
