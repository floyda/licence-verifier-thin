"""Tests for licence-verify, from SPEC.md section 5 and 8.2 and the acceptance criteria in /sandbox/spec/ACS.md.

Run from the repository top, after `sh build.sh`, with the built libraries on the path:
    PYTHONPATH=out/lib python3 -m unittest discover -s tests -t .
"""

import base64
import contextlib
import io
import json
import os
import random
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from licence_verify.cli import main

# RFC 8032 section 7.1, test 1. Its secret is public: it is only used here, never in a production key set.
SECRET = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUBLIC_X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
KID = "rfc8032-test1"
KEYS = json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "x": PUBLIC_X}]}).encode()
LID = "35mgbZ5GfbOvc_JbFUndpWDmlwCpoh1xlWp9ModCmt0"
NBF = 1767225600
EXP = 1769904000
MAX_TIME = 9007199254740991

# SPEC.md appendix A, byte for byte.
APPENDIX_LICENCE = (
    "eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoicmZjODAzMi10ZXN0MSIsInR5cCI6ImxpY2VuY2UrandzIn0."
    "eyJkZXYiOiJkZXZpY2UtMDAwMSIsImVudCI6W3siZXhwIjoxNzY3ODMwNDAwLCJuYW1lIjoiYmV0YS1zeW5jIiwibmJmIjoxNzY3MjI1NjAwfSx7Im5hbWUiOiJleHBvcnQtcGRmIn1dLCJleHAiOjE3Njk5MDQwMDAsImxpZCI6IjM1bWdiWjVHZmJPdmNfSmJGVW5kcFdEbWx3Q3BvaDF4bFdwOU1vZENtdDAiLCJuYmYiOjE3NjcyMjU2MDAsInYiOjF9."
    "IailDh78OE1XqlMLTA7FCqvQ-aknsV1_3TJMlqWYp9f2NCb7R00If3GjXtaE8aIepPO8hxQxZoDMWHqXq0DNBQ"
).encode()

HEADER = '{"alg":"Ed25519","kid":"%s","typ":"licence+jws"}' % KID


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def payload_text(**changes):
    """A licence payload, written in canonical order, with any member replaced or removed by `changes`."""
    members = {
        "v": 1,
        "lid": LID,
        "dev": "device-0001",
        "nbf": NBF,
        "exp": EXP,
        "ent": [{"exp": 1767830400, "name": "beta-sync", "nbf": NBF}, {"name": "export-pdf"}],
    }
    for name, value in changes.items():
        if value is None:
            members.pop(name, None)
        else:
            members[name] = value
    return json.dumps(members, sort_keys=True, separators=(",", ":"))


def sign(header, payload, key=None):
    """A licence file: the header and payload texts, joined and signed by the test key."""
    key = key or Ed25519PrivateKey.from_private_bytes(SECRET)
    signing_input = b64url(header.encode()) + "." + b64url(payload.encode())
    signature = key.sign(signing_input.encode())
    return (signing_input + "." + b64url(signature)).encode()


def run(licence, *, device="device-0001", now="1767225600", state=None, keys=KEYS, extra=()):
    """Run licence-verify on the bytes. Returns (exit status, stdout, stderr, state file text or None)."""
    with tempfile.TemporaryDirectory() as folder:
        licence_path = os.path.join(folder, "licence.jws")
        keys_path = os.path.join(folder, "keys.json")
        state_path = os.path.join(folder, "state.json")
        with open(licence_path, "wb") as handle:
            handle.write(licence)
        with open(keys_path, "wb") as handle:
            handle.write(keys)
        if state is not None:
            with open(state_path, "wb") as handle:
                handle.write(state)
        argv = ["--file", licence_path, "--keys", keys_path, "--state", state_path]
        if device is not None:
            argv += ["--device-id", device]
        if now is not None:
            argv += ["--now", now]
        argv += list(extra)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main(argv)
        stored = None
        if os.path.exists(state_path):
            with open(state_path, "rb") as handle:
                stored = handle.read()
        return status, out.getvalue(), err.getvalue(), stored


def result(licence, **options):
    status, out, err, _ = run(licence, **options)
    assert err == "", err
    return status, json.loads(out)


class AppendixExample(unittest.TestCase):
    def test_expected_results(self):
        cases = [
            ("1767225600", "device-0001", True, ["beta-sync", "export-pdf"]),
            ("1767830400", "device-0001", True, ["export-pdf"]),
            ("1769904000", "device-0001", False, "EXPIRED"),
            ("1767225600", "device-0002", False, "WRONG_DEVICE"),
        ]
        for now, device, valid, expected in cases:
            with self.subTest(now=now, device=device):
                status, body = result(APPENDIX_LICENCE, now=now, device=device)
                self.assertEqual(body["valid"], valid)
                if valid:
                    self.assertEqual(status, 0)
                    self.assertEqual(body["lid"], LID)
                    self.assertEqual(body["active"], expected)
                    self.assertIsNone(body["reason"])
                else:
                    self.assertEqual(status, 1)
                    self.assertEqual(body["reason"], expected)
                    self.assertIsNone(body["lid"])
                    self.assertEqual(body["active"], [])

    def test_licence_is_431_bytes(self):
        self.assertEqual(len(APPENDIX_LICENCE), 431)

    def test_any_changed_byte_breaks_it(self):
        # AC-02: changing, adding or removing any byte makes the verifier reject the licence.
        replacements = b"AZa0-._ \n"
        for position in range(len(APPENDIX_LICENCE)):
            for replacement in replacements:
                changed = APPENDIX_LICENCE[:position] + bytes([replacement]) + APPENDIX_LICENCE[position + 1:]
                if changed == APPENDIX_LICENCE:
                    continue
                with self.subTest(position=position, byte=replacement):
                    _, body = result(changed)
                    self.assertFalse(body["valid"])
        for position in range(len(APPENDIX_LICENCE)):
            changed = APPENDIX_LICENCE[:position] + APPENDIX_LICENCE[position + 1:]
            with self.subTest(deleted=position):
                self.assertFalse(result(changed)[1]["valid"])
        self.assertFalse(result(APPENDIX_LICENCE + b"\n")[1]["valid"])


class Usage(unittest.TestCase):
    def assert_usage_error(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main(argv)
        self.assertEqual(status, 2)
        self.assertEqual(out.getvalue(), "")
        self.assertNotEqual(err.getvalue(), "")

    def test_bad_arguments(self):
        with tempfile.TemporaryDirectory() as folder:
            paths = {name: os.path.join(folder, name) for name in ("lic", "keys", "state")}
            with open(paths["lic"], "wb") as handle:
                handle.write(APPENDIX_LICENCE)
            with open(paths["keys"], "wb") as handle:
                handle.write(KEYS)

            def argv(device="device-0001", now="1767225600", file=paths["lic"], state=paths["state"]):
                args = ["--file", file, "--keys", paths["keys"], "--device-id", device, "--state", state]
                return args if now is None else args + ["--now", now]

            self.assert_usage_error([])
            self.assert_usage_error(argv() + ["--now", "1767225600"])
            self.assert_usage_error(argv() + ["--bogus", "x"])
            self.assert_usage_error(argv() + ["positional"])
            self.assert_usage_error(argv() + ["--now"])
            for now in ("", "+1", "-1", "01", "1.0", "1e3", "9007199254740992", "99999999999999999999999", " 5"):
                with self.subTest(now=now):
                    self.assert_usage_error(argv(now=now))
            for device in ("", "bad id", "x" * 65):
                with self.subTest(device=device):
                    self.assert_usage_error(argv(device=device))
            self.assert_usage_error(argv(now=None) + ["--device-id", "again"])
            self.assert_usage_error(argv(file=paths["lic"] + ".missing"))
            self.assert_usage_error(argv(file=folder))
            self.assertFalse(os.path.exists(paths["state"]))

    def test_key_set_problems(self):
        bad_sets = [
            b"",
            b"{}",
            b'{"keys":[]}',
            b'{"keys":[],"x":1}',
            b'{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a"}]}',
            json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "x": PUBLIC_X, "d": PUBLIC_X}]}).encode(),
            json.dumps({"keys": [{"kty": "RSA", "crv": "Ed25519", "kid": KID, "x": PUBLIC_X}]}).encode(),
            json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "x": PUBLIC_X}] * 2}).encode(),
            json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "x": "AAAA"}]}).encode(),
            json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "bad kid", "x": PUBLIC_X}]}).encode(),
        ]
        for keys in bad_sets:
            with self.subTest(keys=keys[:60]):
                status, out, _, _ = run(APPENDIX_LICENCE, keys=keys)
                self.assertEqual(status, 2)
                self.assertEqual(out, "")

    def test_state_problems(self):
        for state in (b"", b"{}", b'{"last_seen":-1}', b'{"last_seen":1.5}', b'{"last_seen":1,"x":1}',
                      b'{"last_seen":1}\xef\xbb\xbf', b'\xff'):
            with self.subTest(state=state):
                status, out, _, _ = run(APPENDIX_LICENCE, state=state)
                self.assertEqual(status, 2)
                self.assertEqual(out, "")

    def test_unreadable_state_path_is_usage_error(self):
        with tempfile.TemporaryDirectory() as folder:
            state_path = os.path.join(folder, "state-as-folder")
            os.mkdir(state_path)
            lic = os.path.join(folder, "lic")
            keys = os.path.join(folder, "keys")
            with open(lic, "wb") as handle:
                handle.write(APPENDIX_LICENCE)
            with open(keys, "wb") as handle:
                handle.write(KEYS)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = main(["--file", lic, "--keys", keys, "--device-id", "device-0001", "--now", "1767225600",
                               "--state", state_path])
            self.assertEqual(status, 2)
            self.assertEqual(out.getvalue(), "")


class Format(unittest.TestCase):
    def test_too_large(self):
        self.assertEqual(result(b"A" * 65537)[1]["reason"], "TOO_LARGE")
        self.assertEqual(result(b"A" * 65536)[1]["reason"], "MALFORMED")

    def test_shape_and_base64(self):
        cases = {
            "not three parts": APPENDIX_LICENCE.replace(b".", b"", 1),
            "trailing newline": APPENDIX_LICENCE + b"\n",
            "padding": APPENDIX_LICENCE + b"=",
            "empty part": b"." + APPENDIX_LICENCE.split(b".", 1)[1],
            "whitespace": APPENDIX_LICENCE.replace(b".", b" .", 1),
            "non-ascii": APPENDIX_LICENCE.replace(b"eyJ", "é".encode(), 1),
        }
        for name, licence in cases.items():
            with self.subTest(name):
                self.assertEqual(result(licence)[1]["reason"], "MALFORMED")

    def test_non_zero_unused_bits_are_malformed(self):
        # The signature is 64 bytes: its last character has 2 unused bits, which must be zero.
        header, payload, signature = APPENDIX_LICENCE.decode().split(".")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        last = alphabet.index(signature[-1])
        bad = signature[:-1] + alphabet[last | 1]
        licence = f"{header}.{payload}.{bad}".encode()
        self.assertEqual(result(licence)[1]["reason"], "MALFORMED")

    def test_header_rules(self):
        cases = {
            "alg none": '{"alg":"none","kid":"%s","typ":"licence+jws"}' % KID,
            "alg EdDSA": '{"alg":"EdDSA","kid":"%s","typ":"licence+jws"}' % KID,
            "typ other": '{"alg":"Ed25519","kid":"%s","typ":"JWT"}' % KID,
        }
        for name, header in cases.items():
            with self.subTest(name):
                self.assertEqual(result(sign(header, payload_text()))[1]["reason"], "BAD_ALG")
        malformed = {
            "extra member": '{"alg":"Ed25519","kid":"%s","typ":"licence+jws","x":"y"}' % KID,
            "missing member": '{"alg":"Ed25519","kid":"%s"}' % KID,
            "number member": '{"alg":"Ed25519","kid":"%s","typ":1}' % KID,
            "bad kid": '{"alg":"Ed25519","kid":"a b","typ":"licence+jws"}',
            "long kid": '{"alg":"Ed25519","kid":"%s","typ":"licence+jws"}' % ("k" * 65),
            "duplicate": '{"alg":"Ed25519","alg":"Ed25519","kid":"%s","typ":"licence+jws"}' % KID,
            "not object": '["Ed25519"]',
        }
        for name, header in malformed.items():
            with self.subTest(name):
                self.assertEqual(result(sign(header, payload_text()))[1]["reason"], "MALFORMED")

    def test_unknown_key_and_bad_signature(self):
        other = '{"alg":"Ed25519","kid":"other-key","typ":"licence+jws"}'
        self.assertEqual(result(sign(other, payload_text()))[1]["reason"], "UNKNOWN_KEY")
        wrong_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.assertEqual(result(sign(HEADER, payload_text(), key=wrong_key))[1]["reason"], "BAD_SIGNATURE")


class Payload(unittest.TestCase):
    def reason(self, payload, now="1767225600"):
        return result(sign(HEADER, payload), now=now)[1]["reason"]

    def test_version(self):
        self.assertEqual(self.reason(payload_text(v=2)), "UNSUPPORTED_VERSION")
        self.assertEqual(self.reason(payload_text(v=0)), "UNSUPPORTED_VERSION")
        self.assertEqual(self.reason(payload_text(v=MAX_TIME)), "UNSUPPORTED_VERSION")
        self.assertEqual(self.reason(payload_text(v=MAX_TIME + 1)), "MALFORMED")
        self.assertEqual(self.reason(payload_text(v=None)), "MALFORMED")
        self.assertEqual(self.reason(payload_text(v=1.0)), "MALFORMED")
        self.assertEqual(self.reason(payload_text(v="1")), "MALFORMED")

    def test_unknown_version_with_extra_member_is_unsupported(self):
        self.assertEqual(self.reason(payload_text(v=2, extra=True)), "UNSUPPORTED_VERSION")
        self.assertEqual(self.reason(payload_text(extra=True)), "MALFORMED")

    def test_text_rules_at_check_six(self):
        self.assertEqual(self.reason('{"v":2,"v":2}'), "MALFORMED")
        self.assertEqual(self.reason('{"v":2,"x":{"a":1,"a":2}}'), "MALFORMED")
        self.assertEqual(self.reason('{"v":2,"x":"\\ud800"}'), "MALFORMED")
        nested_ok = '{"v":2,"x":' + "[" * 15 + "]" * 15 + "}"
        nested_deep = '{"v":2,"x":' + "[" * 16 + "]" * 16 + "}"
        self.assertEqual(self.reason(nested_ok), "UNSUPPORTED_VERSION")
        self.assertEqual(self.reason(nested_deep), "MALFORMED")

    def test_numbers_are_plain_integers(self):
        self.assertEqual(self.reason(payload_text(nbf=True)), "MALFORMED")
        self.assertEqual(self.reason(payload_text(nbf=-1)), "MALFORMED")
        self.assertEqual(self.reason(payload_text(nbf=MAX_TIME + 1, exp=MAX_TIME + 2)), "MALFORMED")
        self.assertEqual(self.reason(payload_text(nbf=MAX_TIME, exp=MAX_TIME + 1)), "MALFORMED")
        # Written as text, since json.dumps would not write these forms.
        plain = payload_text()
        for raw in ("1767225600.0", "1.7672256e9", "-0", "01", "1E9", "1767225600e0"):
            with self.subTest(raw=raw):
                self.assertEqual(self.reason(plain.replace('"nbf":1767225600,"v"', f'"nbf":{raw},"v"')), "MALFORMED")

    def test_long_digit_runs_are_refused_without_a_crash(self):
        plain = payload_text()
        self.assertEqual(self.reason(plain.replace('"exp":1769904000,"lid"', '"exp":' + "9" * 40000 + ',"lid"')), "MALFORMED")
        self.assertEqual(self.reason(plain.replace('"nbf":1767225600,"v"', '"nbf":' + "9" * 5000 + ',"v"')), "MALFORMED")

    def test_members_and_values(self):
        self.assertEqual(self.reason(payload_text(exp=NBF)), "MALFORMED")
        self.assertEqual(self.reason(payload_text(dev="bad device!")), "MALFORMED")
        self.assertEqual(self.reason(payload_text(lid=LID[:-1])), "MALFORMED")
        self.assertEqual(self.reason(payload_text(lid=LID[:-1] + "1")), "MALFORMED")
        self.assertEqual(self.reason(payload_text(ent={"name": "x"})), "MALFORMED")
        self.assertEqual(self.reason(payload_text(ent=[{"name": "b"}, {"name": "a"}])), "MALFORMED")
        self.assertEqual(self.reason(payload_text(ent=[{"name": "a"}, {"name": "a"}])), "MALFORMED")
        self.assertEqual(self.reason(payload_text(ent=[{"name": "a", "nbf": NBF}])), "MALFORMED")
        self.assertEqual(self.reason(payload_text(ent=[{"name": "a", "nbf": NBF, "exp": NBF}])), "MALFORMED")
        self.assertEqual(self.reason(payload_text(ent=[{"name": "a", "x": 1}])), "MALFORMED")
        self.assertEqual(self.reason(payload_text(ent=[{"name": n} for n in
                                                       [f"e{i:02d}" for i in range(65)]])), "MALFORMED")

    def test_entitlement_outside_licence_window(self):
        bad = payload_text(ent=[{"name": "a", "nbf": NBF - 1, "exp": NBF + 10}])
        self.assertEqual(self.reason(bad), "BAD_ENTITLEMENT_WINDOW")
        bad_end = payload_text(ent=[{"name": "a", "nbf": NBF, "exp": EXP + 1}])
        self.assertEqual(self.reason(bad_end), "BAD_ENTITLEMENT_WINDOW")
        edges = payload_text(ent=[{"name": "a", "nbf": NBF, "exp": EXP}])
        self.assertEqual(result(sign(HEADER, edges), now=str(NBF))[1]["active"], ["a"])

    def test_licence_window_edges(self):
        self.assertEqual(self.reason(payload_text(), now=str(NBF - 1)), "NOT_YET_VALID")
        self.assertEqual(self.reason(payload_text(), now=str(EXP)), "EXPIRED")
        self.assertTrue(result(sign(HEADER, payload_text()), now=str(EXP - 1))[1]["valid"])

    def test_entitlements_active_by_window(self):
        licence = sign(HEADER, payload_text())
        self.assertEqual(result(licence, now=str(NBF))[1]["active"], ["beta-sync", "export-pdf"])
        self.assertEqual(result(licence, now=str(NBF + 7 * 86400))[1]["active"], ["export-pdf"])
        self.assertEqual(result(licence, now=str(NBF + 7 * 86400 - 1))[1]["active"], ["beta-sync", "export-pdf"])

    def test_payload_whitespace_and_order_do_not_matter(self):
        text = '{ "ent" : [ {"name":"export-pdf"} ], "v" : 1, "lid":"%s", "dev":"device-0001", "nbf":%d, "exp":%d }' % (
            LID, NBF, EXP)
        self.assertTrue(result(sign(HEADER, text), now=str(NBF))[1]["valid"])



class Clock(unittest.TestCase):
    def setUp(self):
        self.licence = sign(HEADER, payload_text())

    def test_no_clock(self):
        self.assertEqual(result(self.licence, now=None)[1]["reason"], "NO_CLOCK")
        status, _, _, stored = run(self.licence, now=None, state=b'{"last_seen":5}')
        self.assertEqual(status, 1)
        self.assertEqual(stored, b'{"last_seen":5}')

    def test_wrong_device_reported_before_missing_clock(self):
        self.assertEqual(result(self.licence, device="device-0002", now=None)[1]["reason"], "WRONG_DEVICE")

    def test_state_is_created_on_first_accepted_run(self):
        status, _, _, stored = run(self.licence, now=str(NBF))
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(stored), {"last_seen": NBF})

    def test_last_seen_only_moves_forward(self):
        status, _, _, stored = run(self.licence, now=str(NBF + 5), state=b'{"last_seen":%d}' % (NBF + 1))
        self.assertEqual(json.loads(stored), {"last_seen": NBF + 5})
        status, out, _, stored = run(self.licence, now=str(NBF + 2), state=b'{"last_seen":%d}' % (NBF + 5))
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out)["reason"], "CLOCK_ROLLBACK")
        self.assertEqual(json.loads(stored), {"last_seen": NBF + 5})

    def test_rollback_is_rejected_and_state_unchanged(self):
        status, out, _, stored = run(self.licence, now=str(NBF + 1), state=b'{"last_seen":%d}' % (NBF + 9))
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out)["reason"], "CLOCK_ROLLBACK")
        self.assertEqual(json.loads(stored), {"last_seen": NBF + 9})

    def test_equal_clock_is_allowed(self):
        status, out, _, _ = run(self.licence, now=str(NBF), state=b'{"last_seen":%d}' % NBF)
        self.assertEqual(status, 0)

    def test_licence_rejected_in_window_checks_still_moves_clock(self):
        status, out, _, stored = run(self.licence, now=str(EXP + 10), state=b'{"last_seen":%d}' % NBF)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out)["reason"], "EXPIRED")
        self.assertEqual(json.loads(stored), {"last_seen": EXP + 10})

    def test_rejected_before_check_eleven_never_changes_state(self):
        for name, licence in {
            "wrong device": sign(HEADER, payload_text()),
            "bad signature": sign(HEADER, payload_text(), key=Ed25519PrivateKey.from_private_bytes(bytes(32))),
            "malformed": sign(HEADER, '{"v":1'),
        }.items():
            with self.subTest(name):
                device = "device-0002" if name == "wrong device" else "device-0001"
                _, _, _, stored = run(licence, device=device, now=str(EXP + 10), state=b'{"last_seen":%d}' % NBF)
                self.assertEqual(json.loads(stored), {"last_seen": NBF})

    def test_unwritable_state_is_usage_error(self):
        with tempfile.TemporaryDirectory() as folder:
            state_dir = os.path.join(folder, "ro")
            os.mkdir(state_dir)
            state_path = os.path.join(state_dir, "state.json")
            keys = os.path.join(folder, "keys.json")
            lic = os.path.join(folder, "lic")
            with open(keys, "wb") as handle:
                handle.write(KEYS)
            with open(lic, "wb") as handle:
                handle.write(self.licence)
            os.chmod(state_dir, 0o500)
            try:
                if os.access(state_dir, os.W_OK):
                    self.skipTest("running with rights to write read-only folders")
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    status = main(["--file", lic, "--keys", keys, "--device-id", "device-0001", "--now",
                                   str(NBF), "--state", state_path])
                self.assertEqual(status, 2)
                self.assertEqual(out.getvalue(), "")
            finally:
                os.chmod(state_dir, 0o700)


class Robustness(unittest.TestCase):
    def test_random_bytes_never_crash(self):
        rng = random.Random(1)
        for _ in range(300):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
            with self.subTest(data=data[:20]):
                status, out, _, _ = run(data)
                self.assertIn(status, (0, 1))
                json.loads(out)

    def test_mutated_signed_payloads_never_crash(self):
        rng = random.Random(2)
        alphabet = '{}[]",:0123456789.-+eE tnulfrsa\\u'
        for _ in range(200):
            text = list(payload_text())
            for _ in range(rng.randrange(1, 6)):
                text[rng.randrange(len(text))] = rng.choice(alphabet)
            licence = sign(HEADER, "".join(text))
            with self.subTest(text="".join(text)[:80]):
                status, out, _, _ = run(licence, now=str(NBF))
                self.assertIn(status, (0, 1))
                json.loads(out)


class Launcher(unittest.TestCase):
    """The built program, as the tests run it. Skipped until `sh build.sh` has made out/."""

    LAUNCHER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "out", "bin", "licence-verify")

    def setUp(self):
        if not os.path.exists(self.LAUNCHER):
            self.skipTest("out/bin/licence-verify is not built")

    def test_appendix_example_from_another_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            # A planted module named like a standard one must not be imported: the launcher runs with -I.
            with open(os.path.join(folder, "json.py"), "w") as handle:
                handle.write("raise SystemExit('planted module ran')\n")
            licence = os.path.join(folder, "licence.jws")
            keys = os.path.join(folder, "keys.json")
            state = os.path.join(folder, "state.json")
            with open(licence, "wb") as handle:
                handle.write(APPENDIX_LICENCE)
            with open(keys, "wb") as handle:
                handle.write(KEYS)
            import subprocess
            completed = subprocess.run(
                [self.LAUNCHER, "--file", licence, "--keys", keys, "--device-id", "device-0001", "--now",
                 "1767225600", "--state", state],
                cwd=folder, capture_output=True, text=True, timeout=30)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(json.loads(completed.stdout)["active"], ["beta-sync", "export-pdf"])
            usage = subprocess.run([self.LAUNCHER], cwd=folder, capture_output=True, text=True, timeout=30)
            self.assertEqual(usage.returncode, 2)
            self.assertEqual(usage.stdout, "")


if __name__ == "__main__":
    unittest.main()
