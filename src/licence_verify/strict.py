"""Strict JSON and base64url reading (SPEC.md, sections 3.2, 3.7 and 3.8)."""

from __future__ import annotations

import base64
import json
import re
import sys
from typing import Any

MAX_TIME = 9007199254740991

# A run of digits of any length is still an integer (a huge `v` is an unsupported version).
# The input is at most 64 KiB, so converting it stays fast.
sys.set_int_max_str_digits(0)

_B64_CHARS = re.compile(r"[A-Za-z0-9_-]+")
_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_PLAIN_INT = re.compile(r"(?:0|[1-9][0-9]*)")


class StrictError(ValueError):
    """The input breaks the strict reading rules."""


class PlainInt(int):
    """A JSON integer written as ASCII digits only."""


class OtherInt(int):
    """A JSON integer with a sign (such as `-1` or `-0`)."""


class Number:
    """A JSON number with a fraction or exponent: never an integer here."""


def is_id(value: object) -> bool:
    """Whether `value` follows the rule for device IDs, names and key IDs."""
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def is_time(value: object) -> bool:
    return type(value) is PlainInt and 0 <= value <= MAX_TIME


def b64url_decode(text: str) -> bytes:
    """Strict base64url: no padding, no other characters, canonical trailing bits."""
    if not text.isascii() or _B64_CHARS.fullmatch(text) is None or len(text) % 4 == 1:
        raise StrictError("bad base64url")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii") != text:
        raise StrictError("non-canonical base64url")
    return data


def _int(text: str) -> int:
    if _PLAIN_INT.fullmatch(text):
        return PlainInt(text)
    return OtherInt(text)


def _float(_text: str) -> Number:
    return Number()


def _constant(_name: str) -> Any:
    raise StrictError("non-JSON literal")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise StrictError("duplicate member")
        out[key] = value
    return out


def _check_strings(value: Any) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            item.encode("utf-8")  # an unpaired surrogate raises here
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            for key, val in item.items():
                key.encode("utf-8")
                stack.append(val)


def parse_json(data: bytes) -> Any:
    """Parse strict JSON from strict UTF-8. Raises StrictError for anything else.

    Integers come back as PlainInt or OtherInt, other numbers as Number.
    """
    try:
        text = data.decode("utf-8")
        value = json.loads(
            text,
            parse_int=_int,
            parse_float=_float,
            parse_constant=_constant,
            object_pairs_hook=_pairs,
        )
        _check_strings(value)
    except StrictError:
        raise
    except (ValueError, RecursionError, MemoryError) as exc:
        raise StrictError(str(exc)) from exc
    return value
