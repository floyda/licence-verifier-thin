"""End-to-end tests of the verifier, driven through `run` and the real program."""

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from licence_verify.cli import UsageError, run

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
KEY = Ed25519PrivateKey.from_private_bytes(SEED)
X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
KID = "rfc8032-test1"
LID = "35mgbZ5GfbOvc_JbFUndpWDmlwCpoh1xlWp9ModCmt0"
EXAMPLE = (
    "eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoicmZjODAzMi10ZXN0MSIsInR5cCI6ImxpY2VuY2UrandzIn0."
    "eyJkZXYiOiJkZXZpY2UtMDAwMSIsImVudCI6W3siZXhwIjoxNzY3ODMwNDAwLCJuYW1lIjoiYmV0YS1zeW5jIiwi"
    "bmJmIjoxNzY3MjI1NjAwfSx7Im5hbWUiOiJleHBvcnQtcGRmIn1dLCJleHAiOjE3Njk5MDQwMDAsImxpZCI6IjM1"
    "bWdiWjVHZmJPdmNfSmJGVW5kcFdEbWx3Q3BvaDF4bFdwOU1vZENtdDAiLCJuYmYiOjE3NjcyMjU2MDAsInYiOjF9."
    "IailDh78OE1XqlMLTA7FCqvQ-aknsV1_3TJMlqWYp9f2NCb7R00If3GjXtaE8aIepPO8hxQxZoDMWHqXq0DNBQ"
)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def licence(payload: Any, header: Any = None, raw: bool = False) -> str:
    if header is None:
        header = {"alg": "Ed25519", "kid": KID, "typ": "licence+jws"}
    h = b64(header if isinstance(header, bytes) else json.dumps(header).encode())
    p = b64(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
    sig = b64(KEY.sign(f"{h}.{p}".encode()))
    return f"{h}.{p}.{sig}"


def good(**over: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "v": 1, "lid": LID, "dev": "d1", "nbf": 100, "exp": 200,
        "ent": [{"name": "a", "nbf": 100, "exp": 150}, {"name": "b"}],
    }  # fmt: skip
    doc.update(over)
    return {k: v for k, v in doc.items() if v is not None}


class Env:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.keys = tmp / "keys.json"
        self.keys.write_text(
            json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "x": X}]})
        )
        self.state = tmp / "state.json"
        self.file = tmp / "lic"

    def go(self, text: str | bytes, now: int | None = 120, dev: str = "d1") -> dict[str, Any]:
        self.file.write_bytes(text if isinstance(text, bytes) else text.encode())
        argv = ["--file", str(self.file), "--keys", str(self.keys), "--device-id", dev,
                "--state", str(self.state)]  # fmt: skip
        if now is not None:
            argv += ["--now", str(now)]
        status, out = run(argv)
        result: dict[str, Any] = json.loads(out)
        assert status == (0 if result["valid"] else 1)
        return result


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def test_appendix(env: Env) -> None:
    r = env.go(EXAMPLE, 1767300000, "device-0001")
    assert r == {"valid": True, "reason": None, "lid": LID, "active": ["beta-sync", "export-pdf"]}
    assert env.go(EXAMPLE, 1768000000, "device-0001")["active"] == ["export-pdf"]
    assert env.go(EXAMPLE, 1770000000, "device-0001")["reason"] == "EXPIRED"
    assert env.go(EXAMPLE, 1770000000, "device-0002")["reason"] == "WRONG_DEVICE"


def test_every_single_byte_change_rejects(env: Env) -> None:
    for i in range(len(EXAMPLE)):
        for repl in "Ab.-":
            if EXAMPLE[i] == repl:
                continue
            assert not env.go(EXAMPLE[:i] + repl + EXAMPLE[i + 1 :], 1767300000, "device-0001")[
                "valid"
            ]
        assert not env.go(EXAMPLE[:i] + EXAMPLE[i + 1 :], 1767300000, "device-0001")["valid"]
    assert not env.go(EXAMPLE + "\n", 1767300000, "device-0001")["valid"]
    assert env.go(EXAMPLE + "A", 1767300000, "device-0001")["reason"] == "MALFORMED"


def test_valid_and_windows(env: Env) -> None:
    lic = licence(good())
    r = env.go(lic, 120)
    assert r["valid"] and r["active"] == ["a", "b"]
    assert env.go(lic, 150)["active"] == ["b"]
    assert env.go(lic, 99)["reason"] == "CLOCK_ROLLBACK"  # state now holds 150
    env.state.unlink()
    assert env.go(lic, 99)["reason"] == "NOT_YET_VALID"
    assert env.go(lic, 200)["reason"] == "EXPIRED"


def test_check_order(env: Env) -> None:
    assert env.go("x" * 65537)["reason"] == "TOO_LARGE"
    assert env.go(b"")["reason"] == "MALFORMED"
    assert (
        env.go(licence(good(), {"alg": "none", "kid": KID, "typ": "licence+jws"}))["reason"]
        == "BAD_ALG"
    )
    assert (
        env.go(licence(good(), {"alg": "EdDSA", "kid": KID, "typ": "licence+jws"}))["reason"]
        == "BAD_ALG"
    )
    assert (
        env.go(licence(good(), {"alg": "Ed25519", "kid": "zz", "typ": "licence+jws"}))["reason"]
        == "UNKNOWN_KEY"
    )
    h, p, s = licence(good()).split(".")
    assert env.go(f"{h}.{p}.{b64(bytes(64))}")["reason"] == "BAD_SIGNATURE"
    assert env.go(licence(good(v=2, extra=1)))["reason"] == "UNSUPPORTED_VERSION"
    assert env.go(licence(good(extra=1)))["reason"] == "MALFORMED"
    assert env.go(licence(good(dev="d2")), 120, "d1")["reason"] == "WRONG_DEVICE"
    assert env.go(licence(good()), None)["reason"] == "NO_CLOCK"
    assert (
        env.go(licence(good(ent=[{"name": "a", "nbf": 50, "exp": 150}])))["reason"]
        == "BAD_ENTITLEMENT_WINDOW"
    )
    assert not env.state.exists() or json.loads(env.state.read_text()) == {"last_seen": 120}


@pytest.mark.parametrize(
    "payload",
    [
        good(nbf=1.0), good(nbf=-1), good(nbf=True), good(exp=100), good(lid="A" * 42),
        good(lid=LID[:-1] + "B"), good(dev="bad dev"), good(ent={}),
        good(ent=[{"name": "b"}, {"name": "a"}]),
        good(ent=[{"name": "a"}, {"name": "a"}]), good(ent=[{"name": "a", "nbf": 100}]),
        good(ent=[{"name": "a", "x": 1}]), good(ent=[{"name": "a", "nbf": 100, "exp": 100}]),
        good(ent=[{"name": f"n{i:02}"} for i in range(65)]), good(nbf=2**53), good(v=None),
    ],
)  # fmt: skip
def test_malformed_payloads(env: Env, payload: dict[str, Any]) -> None:
    assert env.go(licence(payload))["reason"] == "MALFORMED"


@pytest.mark.parametrize(
    "raw",
    [
        b'{"v":1,"v":1}', b"[1]", b"\xef\xbb\xbf{}", b'{"v":NaN}', b'{"v":"\\ud800"}', b"\xff",
        b"[" * 40000, b'{"v":' + b"9" * 40000 + b"}", b'{"v":1.0}', b'{"v":1e0}', b"",
    ],
)  # fmt: skip
def test_odd_payload_bytes(env: Env, raw: bytes) -> None:
    assert env.go(licence(raw))["reason"] == "MALFORMED"


def test_header_rules(env: Env) -> None:
    for header in (
        b'{"alg":"Ed25519","kid":"%s","typ":"licence+jws","x":1}' % KID.encode(),
        b'{"alg":"Ed25519","kid":"bad kid","typ":"licence+jws"}',
        b'{"alg":1,"kid":"k","typ":"licence+jws"}',
        b'{"alg":"\\ud800","kid":"k","typ":"licence+jws"}',
        b"[]",
        b"{" * 100,
    ):
        assert env.go(licence(good(), header))["reason"] == "MALFORMED"
    wide = {"alg": "Ed25519", "kid": "k" * 64, "typ": "licence+jws", "pad": " " * 200}
    assert env.go(licence(good(), wide))["reason"] == "MALFORMED"


def test_state_updates(env: Env) -> None:
    lic = licence(good())
    env.go(lic, 120)
    assert json.loads(env.state.read_text()) == {"last_seen": 120}
    env.go(lic, 130)
    assert json.loads(env.state.read_text()) == {"last_seen": 130}
    env.go(lic, 125)
    assert json.loads(env.state.read_text()) == {"last_seen": 130}
    env.go(lic, 500)  # expired, but the clock was still checked
    assert json.loads(env.state.read_text()) == {"last_seen": 500}
    env.go(lic, None)
    env.go(lic, 10, "other")  # wrong device: never reaches the clock
    assert json.loads(env.state.read_text()) == {"last_seen": 500}


def run_args(env: Env, **over: str | None) -> list[str]:
    opts = {"--file": str(env.file), "--keys": str(env.keys), "--device-id": "d1",
            "--now": "120", "--state": str(env.state)}  # fmt: skip
    for k, v in over.items():
        opts["--" + k.replace("_", "-")] = v  # type: ignore[assignment]
    argv: list[str] = []
    for k, v in opts.items():
        if v is not None:
            argv += [k, v]
    return argv


@pytest.mark.parametrize(
    "over",
    [
        {"now": ""}, {"now": "-1"}, {"now": "01"}, {"now": "1.0"}, {"now": str(2**53)},
        {"device_id": ""}, {"device_id": "a b"}, {"device_id": "é"}, {"keys": "/nonexistent"},
        {"file": "/nonexistent"}, {"state": "/nonexistent/dir/state.json"}, {"file": None},
        {"keys": None}, {"state": None}, {"device_id": None},
    ],
)  # fmt: skip
def test_usage_errors(env: Env, over: dict[str, str | None]) -> None:
    env.file.write_text("junk")
    with pytest.raises(UsageError):
        run(run_args(env, **over))


@pytest.mark.parametrize(
    "keys",
    [
        "", "{}", '{"keys":[]}', '{"keys":[],"x":1}', '[{"kty":"OKP"}]', "﻿" + '{"keys":[]}',
        json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "x": X, "d": X}]}),
        json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "x": X + "A"}]}),
        json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "x": X[:-1]}]}),
        json.dumps({"keys": [{"kty": "RSA", "crv": "Ed25519", "kid": KID, "x": X}]}),
        json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "x": X}] * 2}),
    ],
)  # fmt: skip
def test_bad_keys(env: Env, keys: str) -> None:
    env.keys.write_text(keys)
    env.file.write_text("junk")
    with pytest.raises(UsageError):
        run(run_args(env))


@pytest.mark.parametrize(
    "state",
    ["", "{}", '{"last_seen":-1}', '{"last_seen":1.5}', '{"last_seen":1,"x":2}', "[1]", "nope"],
)
def test_bad_state(env: Env, state: str) -> None:
    env.state.write_text(state)
    env.file.write_text("junk")
    with pytest.raises(UsageError):
        run(run_args(env))


def test_state_is_directory_and_unwritable(env: Env) -> None:
    env.file.write_text(licence(good()))
    env.state.mkdir()
    with pytest.raises(UsageError):
        run(run_args(env))
    env.state.rmdir()
    os.chmod(env.tmp, 0o500)
    try:
        if os.access(env.tmp, os.W_OK):
            pytest.skip("directory permissions not enforced")
        with pytest.raises(UsageError):
            run(run_args(env))
    finally:
        os.chmod(env.tmp, 0o700)


def test_program_exit_codes(env: Env) -> None:
    env.file.write_text(licence(good()))
    code = "import sys; from licence_verify.cli import main; main()"
    environ = {**os.environ, "PYTHONPATH": str(Path(__file__).parent.parent / "src")}

    def call(argv: list[str]) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([sys.executable, "-c", code, *argv], capture_output=True, env=environ)

    ok = call(run_args(env))
    assert ok.returncode == 0 and json.loads(ok.stdout)["valid"]
    bad = call(run_args(env, now="999"))
    assert bad.returncode == 1 and json.loads(bad.stdout)["reason"] == "EXPIRED"
    usage = call(run_args(env, now="x"))
    assert usage.returncode == 2 and usage.stdout == b"" and usage.stderr


def test_reads_at_most_65537(env: Env) -> None:
    env.file.write_bytes(b"A" * 10_000_000)
    assert env.go(b"A" * 10_000_000)["reason"] == "TOO_LARGE"


def test_version_forms(env: Env) -> None:
    assert env.go(licence(b'{"v":-1}'))["reason"] == "MALFORMED"
    assert env.go(licence(b'{"v":2.0}'))["reason"] == "MALFORMED"
    assert env.go(licence(b'{"v":2.5}'))["reason"] == "MALFORMED"
    assert env.go(licence(b'{"v":1.0}'))["reason"] == "MALFORMED"
    huge = b'{"v":1,"nbf":' + b"9" * 5000 + b"}"
    assert env.go(licence(huge))["reason"] == "MALFORMED"
    assert env.go(licence(b'{"v":9007199254740991}'))["reason"] == "UNSUPPORTED_VERSION"
    assert env.go(licence(b'{"v":9007199254740992}'))["reason"] == "MALFORMED"
    assert env.go(licence(b'{"v":0}'))["reason"] == "UNSUPPORTED_VERSION"
    long_ = b'{"v":2,"x":' + b"9" * 5000 + b"}"
    assert env.go(licence(long_))["reason"] == "UNSUPPORTED_VERSION"
    neg = b'{"v":2,"x":-' + b"9" * 5000 + b"}"
    assert env.go(licence(neg))["reason"] == "UNSUPPORTED_VERSION"
    assert env.go(licence(b'{"v":1,"x":' + b"9" * 5000 + b"}"))["reason"] == "MALFORMED"


def test_deep_nesting_is_malformed() -> None:
    import pytest

    from licence_verify.strict import StrictError, parse_json

    parse_json(b"[" * 60 + b"]" * 60)
    with pytest.raises(StrictError):
        parse_json(b"[" * 5000 + b"]" * 5000)


def test_surrogate_escape_waits_for_check_8(env: Env) -> None:
    assert env.go(licence(b'{"v":2,"x":"\\ud800"}'))["reason"] == "UNSUPPORTED_VERSION"
    assert env.go(licence(b'{"v":1,"x":"\\ud800"}'))["reason"] == "MALFORMED"
