"""Strict base64url (SPEC.md section 3.2) and the value rules of section 3.8."""

import base64
import re

MAX_TIME = 2**53 - 1

_B64URL = re.compile(r"[A-Za-z0-9_-]+")
_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_PLAIN = re.compile(r"0|[1-9][0-9]*")
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def decode_b64url(text):
    """Return the bytes of a strict base64url string, or None when the string breaks section 3.2."""
    if not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        return None
    remainder = len(text) % 4
    if remainder:
        # The bits beyond the last whole byte must be zero, so each byte string has one encoding.
        unused = 0x0F if remainder == 2 else 0x03
        if _ALPHABET.index(text[-1]) & unused:
            return None
    padding = "=" * ((4 - remainder) % 4)
    return base64.urlsafe_b64decode(text + padding)


def is_id(text):
    """Device IDs, entitlement names and key IDs: 1 to 64 characters from the set in section 3.8."""
    return isinstance(text, str) and _ID.fullmatch(text) is not None


def is_plain_text(text):
    """A plain integer written as a command-line value (section 2): ASCII digits, no sign, no leading zero."""
    return _PLAIN.fullmatch(text) is not None
