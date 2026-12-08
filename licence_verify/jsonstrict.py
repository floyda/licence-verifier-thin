"""Strict JSON reading, as SPEC.md section 3.7 defines it.

Python's json module accepts some things the spec refuses (lone surrogates, duplicate names only with a hook,
unbounded nesting until it hits the recursion limit, and integers with too many digits). This reader does not,
and it never converts a long run of digits to an int, so it cannot crash on one.

Values come back as: dict, list, str, True, False, None, or Number for any JSON number.
"""

import re

MAX_DEPTH = 16

_NUMBER = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")
_HEX = re.compile(r"[0-9a-fA-F]{4}")
_WHITESPACE = " \t\n\r"
_LITERALS = {"true": True, "false": False, "null": None}
# The longest plain integer the spec allows, 9007199254740991, has 16 digits.
_MAX_DIGITS = 16


class JSONError(Exception):
    """The text is not strict JSON, or nests too deeply."""


class Number:
    """A JSON number. `plain` is true for a plain integer; `value` is its int, or None if it has too many digits."""

    __slots__ = ("plain", "value")

    def __init__(self, plain, value):
        self.plain = plain
        self.value = value


def plain_int(item, maximum):
    """Return the int when `item` is a plain integer no greater than `maximum`, else None."""
    if isinstance(item, Number) and item.plain and item.value is not None and item.value <= maximum:
        return item.value
    return None


def loads(data):
    """Parse strict UTF-8 JSON from bytes."""
    if data.startswith(b"\xef\xbb\xbf"):
        raise JSONError("byte-order mark")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise JSONError("invalid UTF-8") from error
    return _Parser(text).document()


class _Parser:
    def __init__(self, text):
        self.text = text
        self.pos = 0

    def document(self):
        self._skip_whitespace()
        value = self._value(0)
        self._skip_whitespace()
        if self.pos != len(self.text):
            raise JSONError("data after the value")
        return value

    def _skip_whitespace(self):
        text = self.text
        while self.pos < len(text) and text[self.pos] in _WHITESPACE:
            self.pos += 1

    def _peek(self):
        if self.pos >= len(self.text):
            raise JSONError("unexpected end of text")
        return self.text[self.pos]

    def _value(self, depth):
        char = self._peek()
        if char == "{":
            return self._object(depth + 1)
        if char == "[":
            return self._array(depth + 1)
        if char == '"':
            return self._string()
        match = _NUMBER.match(self.text, self.pos)
        if match:
            self.pos = match.end()
            return self._number(match)
        for word, value in _LITERALS.items():
            if self.text.startswith(word, self.pos):
                self.pos += len(word)
                return value
        raise JSONError("unexpected character")

    def _number(self, match):
        literal = match.group(0)
        if match.group(2) is None and match.group(3) is None and not literal.startswith("-"):
            if len(literal) > _MAX_DIGITS:
                return Number(True, None)
            return Number(True, int(literal))
        return Number(False, None)

    def _object(self, depth):
        if depth > MAX_DEPTH:
            raise JSONError("nested too deeply")
        self.pos += 1
        members = {}
        self._skip_whitespace()
        if self._peek() == "}":
            self.pos += 1
            return members
        while True:
            self._skip_whitespace()
            if self._peek() != '"':
                raise JSONError("member name must be a string")
            name = self._string()
            if name in members:
                raise JSONError("duplicate member name")
            self._skip_whitespace()
            if self._peek() != ":":
                raise JSONError("expected ':'")
            self.pos += 1
            self._skip_whitespace()
            members[name] = self._value(depth)
            self._skip_whitespace()
            char = self._peek()
            self.pos += 1
            if char == "}":
                return members
            if char != ",":
                raise JSONError("expected ',' or '}'")

    def _array(self, depth):
        if depth > MAX_DEPTH:
            raise JSONError("nested too deeply")
        self.pos += 1
        items = []
        self._skip_whitespace()
        if self._peek() == "]":
            self.pos += 1
            return items
        while True:
            self._skip_whitespace()
            items.append(self._value(depth))
            self._skip_whitespace()
            char = self._peek()
            self.pos += 1
            if char == "]":
                return items
            if char != ",":
                raise JSONError("expected ',' or ']'")

    def _string(self):
        self.pos += 1
        out = []
        while True:
            char = self._peek()
            self.pos += 1
            if char == '"':
                return "".join(out)
            if ord(char) < 0x20:
                raise JSONError("control character in string")
            if char != "\\":
                out.append(char)
                continue
            escape = self._peek()
            self.pos += 1
            if escape in '"\\/':
                out.append(escape)
            elif escape in "bfnrt":
                out.append({"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}[escape])
            elif escape == "u":
                out.append(self._unicode_escape())
            else:
                raise JSONError("bad escape")

    def _unicode_escape(self):
        code = self._hex4()
        if 0xD800 <= code <= 0xDBFF:
            if not self.text.startswith("\\u", self.pos):
                raise JSONError("unpaired surrogate")
            self.pos += 2
            low = self._hex4()
            if not 0xDC00 <= low <= 0xDFFF:
                raise JSONError("unpaired surrogate")
            return chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00))
        if 0xDC00 <= code <= 0xDFFF:
            raise JSONError("unpaired surrogate")
        return chr(code)

    def _hex4(self):
        digits = self.text[self.pos:self.pos + 4]
        if not _HEX.fullmatch(digits):
            raise JSONError("bad unicode escape")
        self.pos += 4
        return int(digits, 16)
