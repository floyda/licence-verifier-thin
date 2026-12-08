from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SRC = str(Path(__file__).resolve().parent.parent / "src")
PRIV = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
LID = base64.urlsafe_b64encode(bytes(32)).rstrip(b"=").decode()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make(payload: Any = None, header: Any = None, raw_payload: bytes | None = None) -> bytes:
    pl: Any = {"v": 1, "lid": LID, "dev": "d1", "nbf": 100, "exp": 200, "ent": []}
    if isinstance(payload, dict):
        pl.update(payload)
    hd: Any = {"alg": "Ed25519", "kid": "k1", "typ": "licence+jws"}
    if isinstance(header, dict):
        hd.update(header)
    h = json.dumps(hd).encode()
    p = raw_payload if raw_payload is not None else json.dumps(pl).encode()
    signing = f"{b64(h)}.{b64(p)}".encode()
    return signing + b"." + b64(PRIV.sign(signing)).encode()


class Env:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        pub = PRIV.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        key = {"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": b64(pub)}
        self.keys = tmp / "keys.json"
        self.keys.write_text(json.dumps({"keys": [key]}))
        self.state = tmp / "state.json"

    def run(
        self, lic: bytes, now: int | None = 150, dev: str = "d1"
    ) -> subprocess.CompletedProcess[str]:
        f = self.tmp / "lic"
        f.write_bytes(lic)
        cmd = [sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {SRC!r}); "
               "from licence_verify.cli import main; main()",
               "--file", str(f), "--keys", str(self.keys), "--device-id", dev,
               "--state", str(self.state)]  # fmt: skip
        if now is not None:
            cmd += ["--now", str(now)]
        return subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ))

    def reason(self, lic: bytes, **kw: Any) -> str | None:
        r = self.run(lic, **kw)
        assert r.returncode in (0, 1), r.stderr
        out: dict[str, Any] = json.loads(r.stdout)
        assert (r.returncode == 0) == out["valid"]
        return out["reason"]  # type: ignore[no-any-return]


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def test_valid_and_active(env: Env) -> None:
    ents = [
        {"name": "a"},
        {"name": "b", "nbf": 100, "exp": 120},
        {"name": "c", "nbf": 140, "exp": 160},
    ]
    r = env.run(make({"ent": ents}))
    assert r.returncode == 0
    out = json.loads(r.stdout)
    assert out["active"] == ["a", "c"]
    assert out["lid"] == LID
    assert json.loads(env.state.read_text()) == {"last_seen": 150}


@pytest.mark.parametrize(
    ("payload", "now", "dev", "reason"),
    [
        ({}, 99, "d1", "NOT_YET_VALID"),
        ({}, 200, "d1", "EXPIRED"),
        ({}, 150, "d2", "WRONG_DEVICE"),
        ({}, None, "d1", "NO_CLOCK"),
        ({"ent": [{"name": "a", "nbf": 50, "exp": 120}]}, 150, "d1", "BAD_ENTITLEMENT_WINDOW"),
        ({"v": 2, "extra": 1}, 150, "d1", "UNSUPPORTED_VERSION"),
        ({"extra": 1}, 150, "d1", "MALFORMED"),
        ({"v": True}, 150, "d1", "MALFORMED"),
        ({"nbf": 1.0}, 150, "d1", "MALFORMED"),
        ({"nbf": -1}, 150, "d1", "MALFORMED"),
        ({"exp": 100}, 150, "d1", "MALFORMED"),
        ({"lid": "abc"}, 150, "d1", "MALFORMED"),
        ({"ent": [{"name": "b"}, {"name": "a"}]}, 150, "d1", "MALFORMED"),
        ({"ent": [{"name": "a"}, {"name": "a"}]}, 150, "d1", "MALFORMED"),
        ({"ent": [{"name": "a", "nbf": 100}]}, 150, "d1", "MALFORMED"),
        ({"dev": "bad id"}, 150, "d1", "MALFORMED"),
    ],
)
def test_payload_rules(env: Env, payload: Any, now: Any, dev: str, reason: str) -> None:
    assert env.reason(make(payload), now=now, dev=dev) == reason


def test_header_rules(env: Env) -> None:
    assert env.reason(make(header={"alg": "none"})) == "BAD_ALG"
    assert env.reason(make(header={"typ": "JWT"})) == "BAD_ALG"
    assert env.reason(make(header={"kid": "other"})) == "UNKNOWN_KEY"
    assert env.reason(make(header={"kid": "bad kid"})) == "MALFORMED"
    assert env.reason(make(header={"x": "y"})) == "MALFORMED"


def test_tamper(env: Env) -> None:
    lic = make()
    assert env.reason(lic) is None
    assert env.reason(lic + b"\n") == "MALFORMED"
    assert env.reason(lic[:-1]) == "MALFORMED"
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    idx = alphabet.index(chr(lic[-1]))
    flipped = lic[:-1] + alphabet[idx ^ 1].encode()
    assert env.reason(flipped) == "MALFORMED"  # non-canonical trailing bits
    mid = bytearray(lic)
    mid[-5] = ord("A") if mid[-5] != ord("A") else ord("B")
    assert env.reason(bytes(mid)) == "BAD_SIGNATURE"
    assert env.reason(lic.replace(b".", b"..", 1)) == "MALFORMED"


def test_size_and_garbage(env: Env) -> None:
    assert env.reason(b"a" * 65537) == "TOO_LARGE"
    assert env.reason(b"") == "MALFORMED"
    assert env.reason(b"\xff\xfe" * 10) == "MALFORMED"
    deep = make(raw_payload=b"[" * 40000)
    assert env.reason(deep) == "MALFORMED"
    assert env.reason(make(raw_payload=b'{"v":1,"exp":' + b"9" * 5000 + b"}")) == "MALFORMED"
    assert env.reason(make(raw_payload=b'{"v":2,"x":NaN}')) == "MALFORMED"
    assert env.reason(make(raw_payload=b'{"v":2,"x":"\\ud800"}')) == "MALFORMED"
    assert env.reason(make(raw_payload=b'{"v":1,"v":1}')) == "MALFORMED"


def test_clock_state(env: Env) -> None:
    env.state.write_text('{"last_seen":160}')
    assert env.reason(make(), now=150) == "CLOCK_ROLLBACK"
    assert env.reason(make(), now=160) is None
    env.state.write_text('{"last_seen":100}')
    env.reason(make(), now=170)
    assert json.loads(env.state.read_text()) == {"last_seen": 170}
    env.reason(make(), now=165)  # rollback: state unchanged
    assert json.loads(env.state.read_text()) == {"last_seen": 170}


def test_usage_errors(env: Env) -> None:
    lic = make()
    for bad in ("", "{}", '{"last_seen":-1}', '{"last_seen":1.0}', '{"last_seen":1,"x":1}'):
        env.state.write_text(bad)
        r = env.run(lic)
        assert (r.returncode, r.stdout) == (2, "")
        assert r.stderr
    env.state.unlink()
    r = env.run(lic, dev="bad id")
    assert (r.returncode, r.stdout) == (2, "")
    env.keys.write_text('{"keys":[]}')
    assert env.run(lic).returncode == 2
    (env.tmp / "nodir").mkdir()
    env.state = env.tmp / "nodir" / "missing" / "s.json"
    env.keys.write_text(json.dumps({"keys": []}))
    assert env.run(lic).returncode == 2


def test_unsavable_state(env: Env) -> None:
    env.state = env.tmp / "missing" / "s.json"
    r = env.run(make())
    assert (r.returncode, r.stdout) == (2, "")


def test_bad_now(env: Env) -> None:
    f = env.tmp / "lic"
    f.write_bytes(make())
    for now in ("", "-1", "01", "1.0", "9007199254740992", "x"):
        r = subprocess.run(
            [sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {SRC!r}); "
             "from licence_verify.cli import main; main()",
             "--file", str(f), "--keys", str(env.keys), "--device-id", "d1",
             "--state", str(env.state), f"--now={now}"],
            capture_output=True, text=True,
        )  # fmt: skip
        assert (r.returncode, r.stdout) == (2, ""), now


def test_unreadable_file(env: Env) -> None:
    r = subprocess.run(
        [sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {SRC!r}); "
         "from licence_verify.cli import main; main()",
         "--file", str(env.tmp), "--keys", str(env.keys), "--device-id", "d1",
         "--state", str(env.state)],
        capture_output=True, text=True,
    )  # fmt: skip
    assert (r.returncode, r.stdout) == (2, "")


def test_very_long_digits_and_deep_nesting(env: Env) -> None:
    assert env.reason(make(raw_payload=b'{"v":' + b"9" * 5000 + b"}")) == "MALFORMED"
    assert (
        env.reason(make(raw_payload=b'{"v":2,"x":' + b"[" * 5000 + b"]" * 5000 + b"}"))
        == "MALFORMED"
    )
    assert (
        env.reason(make(raw_payload=b'{"v":2,"x":"[[[[' + b"[" * 500 + b'"}'))
        == "UNSUPPORTED_VERSION"
    )
    assert env.reason(make({"lid": "A" * 43})) is None
    assert env.reason(make({"lid": "a" * 43})) == "MALFORMED"  # trailing bits not zero
