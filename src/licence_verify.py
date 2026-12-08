"""licence-verify: offline verifier for signed licence files (SPEC.md section 5 and 8.2)."""
import base64
import fcntl
import json
import os
import re
import sys

_here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_here, "..", "lib"))

MAX_INT = 9007199254740991
MAX_FILE = 65536
ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
B64_RE = re.compile(r"[A-Za-z0-9_-]+")
PLAIN_RE = re.compile(r"(0|[1-9][0-9]*)")


class Usage(Exception):
    pass


class Bad(Exception):
    """Raised with a reason code."""


class Num:
    __slots__ = ("plain", "value")

    def __init__(self, plain, value):
        self.plain = plain
        self.value = value


def _int(s):
    if PLAIN_RE.fullmatch(s):
        return Num(True, int(s) if len(s) <= 30 else 10**30)
    return Num(False, 0)


def _float(s):
    return Num(False, 0)


def _const(s):
    raise ValueError("constant")


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate")
        d[k] = v
    return d


def _depth_ok(text):
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > 16:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def _no_surrogates(v):
    stack = [v]
    while stack:
        x = stack.pop()
        if isinstance(x, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in x):
                return False
        elif isinstance(x, list):
            stack.extend(x)
        elif isinstance(x, dict):
            for k, val in x.items():
                stack.append(k)
                stack.append(val)
    return True


def parse_json(data):
    """Strict JSON from bytes; raises ValueError on any violation."""
    text = data.decode("utf-8")  # strict; UnicodeDecodeError is a ValueError
    if not _depth_ok(text):
        raise ValueError("depth")
    v = json.loads(text, parse_int=_int, parse_float=_float,
                   parse_constant=_const, object_pairs_hook=_pairs)
    if not _no_surrogates(v):
        raise ValueError("surrogate")
    return v


def b64_ok(s):
    if not s or not B64_RE.fullmatch(s) or len(s) % 4 == 1:
        return False
    r = len(s) % 4
    if r:
        last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(s[-1])
        if last & (0xF if r == 2 else 0x3):
            return False
    return True


def b64_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def is_time(x):
    return isinstance(x, Num) and x.plain and 0 <= x.value <= MAX_INT


def read_limited(path, limit):
    try:
        with open(path, "rb") as f:
            return f.read(limit)
    except OSError as e:
        raise Usage("cannot read %s: %s" % (path, e))


def parse_args(argv):
    names = {"--file", "--keys", "--device-id", "--now", "--state"}
    got = {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--") and "=" in a:
            k, v = a.split("=", 1)
        else:
            k = a
            if k not in names or i + 1 >= len(argv):
                raise Usage("bad argument: %s" % a)
            i += 1
            v = argv[i]
        if k not in names or k in got:
            raise Usage("bad argument: %s" % a)
        got[k] = v
        i += 1
    for r in ("--file", "--keys", "--device-id", "--state"):
        if r not in got:
            raise Usage("missing %s" % r)
    if not ID_RE.fullmatch(got["--device-id"]):
        raise Usage("bad --device-id")
    now = None
    if "--now" in got:
        s = got["--now"]
        if not PLAIN_RE.fullmatch(s) or int(s) > MAX_INT:
            raise Usage("bad --now")
        now = int(s)
    return got, now


def load_keys(path):
    data = read_limited(path, 1 << 20)
    try:
        doc = parse_json(data)
        if not isinstance(doc, dict) or set(doc) != {"keys"}:
            raise ValueError
        keys = doc["keys"]
        if not isinstance(keys, list) or not keys:
            raise ValueError
        out = {}
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        for k in keys:
            if not isinstance(k, dict) or set(k) != {"kty", "crv", "kid", "x"}:
                raise ValueError
            if k["kty"] != "OKP" or k["crv"] != "Ed25519":
                raise ValueError
            kid, x = k["kid"], k["x"]
            if not isinstance(kid, str) or not ID_RE.fullmatch(kid) or kid in out:
                raise ValueError
            if not isinstance(x, str) or not b64_ok(x):
                raise ValueError
            raw = b64_dec(x)
            if len(raw) != 32:
                raise ValueError
            out[kid] = Ed25519PublicKey.from_public_bytes(raw)
        return out
    except Exception:
        raise Usage("invalid trusted key set")


def load_state(path):
    try:
        data = open(path, "rb").read()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Usage("cannot read state: %s" % e)
    try:
        doc = parse_json(data)
        if not isinstance(doc, dict) or set(doc) != {"last_seen"} or not is_time(doc["last_seen"]):
            raise ValueError
        return doc["last_seen"].value
    except Exception:
        raise Usage("invalid state file")


def save_state(path, value):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, json.dumps({"last_seen": value}).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, path)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise Usage("cannot save state: %s" % e)


def check_payload_shape(p):
    """Check 8. Returns list of entitlements."""
    if set(p) != {"v", "lid", "dev", "nbf", "exp", "ent"}:
        raise Bad("MALFORMED")
    if not is_time(p["nbf"]) or not is_time(p["exp"]) or p["exp"].value <= p["nbf"].value:
        raise Bad("MALFORMED")
    dev, lid, ent = p["dev"], p["lid"], p["ent"]
    if not isinstance(dev, str) or not ID_RE.fullmatch(dev):
        raise Bad("MALFORMED")
    if not isinstance(lid, str) or len(lid) != 43 or not b64_ok(lid) or len(b64_dec(lid)) != 32:
        raise Bad("MALFORMED")
    if not isinstance(ent, list) or len(ent) > 64:
        raise Bad("MALFORMED")
    prev = None
    for e in ent:
        if not isinstance(e, dict) or "name" not in e or not set(e) <= {"name", "nbf", "exp"}:
            raise Bad("MALFORMED")
        name = e["name"]
        if not isinstance(name, str) or not ID_RE.fullmatch(name):
            raise Bad("MALFORMED")
        if ("nbf" in e) != ("exp" in e):
            raise Bad("MALFORMED")
        if "nbf" in e:
            if not is_time(e["nbf"]) or not is_time(e["exp"]) or e["exp"].value <= e["nbf"].value:
                raise Bad("MALFORMED")
        b = name.encode()
        if prev is not None and b <= prev:
            raise Bad("MALFORMED")
        prev = b


def verify(data, keys, device, now, state_ref):
    """Returns (lid, active). Raises Bad(code). state_ref is a callable(clock) to record."""
    if len(data) > MAX_FILE:
        raise Bad("TOO_LARGE")
    try:
        s = data.decode("ascii")
    except UnicodeDecodeError:
        raise Bad("MALFORMED")
    parts = s.split(".")
    if len(parts) != 3 or not all(b64_ok(p) for p in parts) or len(parts[0]) > 256:
        raise Bad("MALFORMED")
    try:
        header = parse_json(b64_dec(parts[0]))
        sig = b64_dec(parts[2])
    except Exception:
        raise Bad("MALFORMED")
    if (not isinstance(header, dict) or set(header) != {"alg", "kid", "typ"}
            or not all(isinstance(header[k], str) for k in header)
            or not ID_RE.fullmatch(header["kid"]) or len(sig) != 64):
        raise Bad("MALFORMED")
    if header["alg"] != "Ed25519" or header["typ"] != "licence+jws":
        raise Bad("BAD_ALG")
    key = keys.get(header["kid"])
    if key is None:
        raise Bad("UNKNOWN_KEY")
    from cryptography.exceptions import InvalidSignature
    try:
        key.verify(sig, (parts[0] + "." + parts[1]).encode("ascii"))
    except InvalidSignature:
        raise Bad("BAD_SIGNATURE")
    try:
        p = parse_json(b64_dec(parts[1]))
    except Exception:
        raise Bad("MALFORMED")
    if not isinstance(p, dict) or "v" not in p or not isinstance(p["v"], Num) \
            or not p["v"].plain or p["v"].value > MAX_INT:
        raise Bad("MALFORMED")
    if p["v"].value != 1:
        raise Bad("UNSUPPORTED_VERSION")
    check_payload_shape(p)
    if p["dev"] != device:
        raise Bad("WRONG_DEVICE")
    if now is None:
        raise Bad("NO_CLOCK")
    last = state_ref("get")
    if last is not None and now < last:
        raise Bad("CLOCK_ROLLBACK")
    state_ref("set")
    nbf, exp = p["nbf"].value, p["exp"].value
    for e in p["ent"]:
        if "nbf" in e and (e["nbf"].value < nbf or e["exp"].value > exp):
            raise Bad("BAD_ENTITLEMENT_WINDOW")
    if now < nbf:
        raise Bad("NOT_YET_VALID")
    if now >= exp:
        raise Bad("EXPIRED")
    active = [e["name"] for e in p["ent"]
              if "nbf" not in e or e["nbf"].value <= now < e["exp"].value]
    return p["lid"], active


def main(argv):
    args, now = parse_args(argv)
    keys = load_keys(args["--keys"])
    state_path = args["--state"]
    try:
        lock = open(state_path + ".lock", "a")
        fcntl.flock(lock, fcntl.LOCK_EX)
    except OSError as e:
        raise Usage("cannot lock state: %s" % e)
    last = load_state(state_path)
    data = read_limited(args["--file"], MAX_FILE + 1)

    def state_ref(op):
        if op == "get":
            return last
        if last is None or now > last:
            save_state(state_path, now)

    try:
        lid, active = verify(data, keys, args["--device-id"], now, state_ref)
        result = {"valid": True, "reason": None, "lid": lid, "active": active}
        code = 0
    except Bad as b:
        result = {"valid": False, "reason": b.args[0], "lid": None, "active": []}
        code = 1
    sys.stdout.write(json.dumps(result) + "\n")
    sys.stdout.flush()
    return code


if __name__ == "__main__":
    try:
        rc = main(sys.argv[1:])
    except Usage as u:
        sys.stderr.write("licence-verify: %s\n" % u)
        rc = 2
    sys.exit(rc)
