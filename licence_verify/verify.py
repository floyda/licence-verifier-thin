"""Checks a licence file (SPEC.md sections 3, 5 and 8.2). Returns a verdict; never prints or exits."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from licence_verify import jsonstrict
from licence_verify.jsonstrict import JSONError, plain_int
from licence_verify.wire import MAX_TIME, decode_b64url, is_id

MAX_FILE_BYTES = 65536
MAX_HEADER_CHARS = 256
MAX_ENTITLEMENTS = 64
FORMAT_VERSION = 1
SIGNATURE_BYTES = 64
LID_CHARS = 43
LID_BYTES = 32


class UsageError(Exception):
    """A problem that ends the run with exit status 2 and no result (SPEC.md section 8.2)."""


class Verdict:
    """The outcome of the checks. `clock_accepted` means the licence passed checks 1 to 11 (section 5.4)."""

    def __init__(self, reason=None, lid=None, active=(), clock_accepted=False):
        self.reason = reason
        self.lid = lid
        self.active = list(active)
        self.clock_accepted = clock_accepted

    @property
    def valid(self):
        return self.reason is None


class _Rejected(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def load_keys(data):
    """Read a trusted key set (section 8.2). Returns {kid: Ed25519PublicKey}; anything else is a usage error."""
    try:
        document = jsonstrict.loads(data)
    except JSONError as error:
        raise UsageError(f"key set is not strict JSON: {error}") from error
    if not isinstance(document, dict) or set(document) != {"keys"}:
        raise UsageError("key set must be an object with exactly the member keys")
    entries = document["keys"]
    if not isinstance(entries, list) or not entries:
        raise UsageError("keys must be a non-empty array")
    keys = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"kty", "crv", "kid", "x"}:
            raise UsageError("each key must have exactly the members kty, crv, kid and x")
        if entry["kty"] != "OKP" or entry["crv"] != "Ed25519":
            raise UsageError("each key must be an Ed25519 OKP key")
        kid = entry["kid"]
        if not is_id(kid):
            raise UsageError("key ID breaks the value rules")
        if kid in keys:
            raise UsageError("two keys share a key ID")
        raw = decode_b64url(entry["x"]) if isinstance(entry["x"], str) else None
        if raw is None or len(raw) != 32:
            raise UsageError("key x must be 32 bytes of base64url")
        try:
            keys[kid] = Ed25519PublicKey.from_public_bytes(raw)
        except Exception as error:
            raise UsageError("key cannot be loaded") from error
    return keys


def check_licence(data, keys, device_id, now, last_seen):
    """Run the checks of section 5.2 in order on the licence bytes `data`."""
    try:
        return _check(data, keys, device_id, now, last_seen)
    except _Rejected as rejected:
        return Verdict(reason=rejected.reason)


def _check(data, keys, device_id, now, last_seen):
    # Check 1.
    if len(data) > MAX_FILE_BYTES:
        raise _Rejected("TOO_LARGE")

    # Check 2: three parts, each strict base64url, and the header and signature shapes.
    parts = data.split(b".")
    if len(parts) != 3:
        raise _Rejected("MALFORMED")
    texts = []
    for part in parts:
        try:
            texts.append(part.decode("ascii"))
        except UnicodeDecodeError:
            raise _Rejected("MALFORMED") from None
    header_text, payload_text, signature_text = texts
    if any(decode_b64url(text) is None for text in texts) or len(header_text) > MAX_HEADER_CHARS:
        raise _Rejected("MALFORMED")
    header = _json_object(decode_b64url(header_text))
    if header is None or set(header) != {"alg", "kid", "typ"}:
        raise _Rejected("MALFORMED")
    if not all(isinstance(header[name], str) for name in header) or not is_id(header["kid"]):
        raise _Rejected("MALFORMED")
    signature = decode_b64url(signature_text)
    if len(signature) != SIGNATURE_BYTES:
        raise _Rejected("MALFORMED")

    # Check 3.
    if header["alg"] != "Ed25519" or header["typ"] != "licence+jws":
        raise _Rejected("BAD_ALG")

    # Check 4.
    key = keys.get(header["kid"])
    if key is None:
        raise _Rejected("UNKNOWN_KEY")

    # Check 5: over the signing input exactly as received.
    signing_input = data[: len(header_text) + 1 + len(payload_text)]
    try:
        key.verify(signature, signing_input)
    except InvalidSignature:
        raise _Rejected("BAD_SIGNATURE") from None

    # Check 6: the payload is strict JSON with a usable v.
    try:
        payload = jsonstrict.loads(decode_b64url(payload_text))
    except JSONError:
        raise _Rejected("MALFORMED") from None
    if not isinstance(payload, dict):
        raise _Rejected("MALFORMED")
    version = plain_int(payload.get("v"), MAX_TIME)
    if version is None:
        raise _Rejected("MALFORMED")

    # Check 7.
    if version != FORMAT_VERSION:
        raise _Rejected("UNSUPPORTED_VERSION")

    # Check 8.
    licence = _licence_fields(payload)

    # Check 9.
    if licence["dev"] != device_id:
        raise _Rejected("WRONG_DEVICE")

    # Check 10.
    if now is None:
        raise _Rejected("NO_CLOCK")

    # Check 11.
    if last_seen is not None and now < last_seen:
        raise _Rejected("CLOCK_ROLLBACK")

    # Passed checks 1 to 11: the licence is genuine, for this device, and its clock has not gone backward. The
    # clock is trusted from here on, even when a later check rejects the licence (section 5.4).
    # Check 12.
    for entitlement in licence["ent"]:
        if "nbf" in entitlement and (entitlement["nbf"] < licence["nbf"] or entitlement["exp"] > licence["exp"]):
            return Verdict(reason="BAD_ENTITLEMENT_WINDOW", clock_accepted=True)

    # Check 13.
    if now < licence["nbf"]:
        return Verdict(reason="NOT_YET_VALID", clock_accepted=True)

    # Check 14.
    if now >= licence["exp"]:
        return Verdict(reason="EXPIRED", clock_accepted=True)

    active = [e["name"] for e in licence["ent"] if _is_active(e, now)]
    return Verdict(lid=licence["lid"], active=sorted(active, key=_bytes), clock_accepted=True)


def _is_active(entitlement, now):
    if "nbf" not in entitlement:
        return True
    return entitlement["nbf"] <= now < entitlement["exp"]


def _bytes(text):
    return text.encode("utf-8")


def _json_object(raw):
    """The decoded JSON object, or None if the bytes are not strict JSON or not an object."""
    try:
        value = jsonstrict.loads(raw)
    except JSONError:
        return None
    return value if isinstance(value, dict) else None


def _licence_fields(payload):
    """Check 8: the members, their types and their value rules. Returns the fields used later."""
    if set(payload) != {"v", "lid", "dev", "nbf", "exp", "ent"}:
        raise _Rejected("MALFORMED")
    lid = payload["lid"]
    if not isinstance(lid, str) or len(lid) != LID_CHARS:
        raise _Rejected("MALFORMED")
    lid_bytes = decode_b64url(lid)
    if lid_bytes is None or len(lid_bytes) != LID_BYTES:
        raise _Rejected("MALFORMED")
    if not is_id(payload["dev"]):
        raise _Rejected("MALFORMED")
    nbf = _time(payload["nbf"])
    exp = _time(payload["exp"])
    if exp <= nbf:
        raise _Rejected("MALFORMED")
    entries = payload["ent"]
    if not isinstance(entries, list) or len(entries) > MAX_ENTITLEMENTS:
        raise _Rejected("MALFORMED")
    entitlements = [_entitlement(entry) for entry in entries]
    names = [entry["name"] for entry in entitlements]
    if any(_bytes(a) >= _bytes(b) for a, b in zip(names, names[1:])):
        raise _Rejected("MALFORMED")
    return {"lid": lid, "dev": payload["dev"], "nbf": nbf, "exp": exp, "ent": entitlements}


def _entitlement(entry):
    if not isinstance(entry, dict) or not set(entry) <= {"name", "nbf", "exp"} or "name" not in entry:
        raise _Rejected("MALFORMED")
    if not is_id(entry["name"]):
        raise _Rejected("MALFORMED")
    if ("nbf" in entry) != ("exp" in entry):
        raise _Rejected("MALFORMED")
    if "nbf" not in entry:
        return {"name": entry["name"]}
    nbf = _time(entry["nbf"])
    exp = _time(entry["exp"])
    if exp <= nbf:
        raise _Rejected("MALFORMED")
    return {"name": entry["name"], "nbf": nbf, "exp": exp}


def _time(item):
    value = plain_int(item, MAX_TIME)
    if value is None:
        raise _Rejected("MALFORMED")
    return value


def read_last_seen(data):
    """Read the state file's bytes (section 8.2). Returns the last time seen, or None; anything else is a usage error."""
    try:
        document = jsonstrict.loads(data)
    except JSONError as error:
        raise UsageError(f"state file is not strict JSON: {error}") from error
    if not isinstance(document, dict) or set(document) != {"last_seen"}:
        raise UsageError("state file must be an object with exactly the member last_seen")
    value = plain_int(document["last_seen"], MAX_TIME)
    if value is None:
        raise UsageError("last_seen must be a time")
    return value
