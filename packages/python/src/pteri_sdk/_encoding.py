"""Byte and text helpers. They match the JavaScript SDK exactly, including edge cases."""

from __future__ import annotations

import base64
import binascii
import json
import re

_HEX_RE = re.compile(r"[0-9a-fA-F]*")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _join_surrogates(text: str, errors: str) -> str:
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", errors)


def utf8(text: str) -> bytes:
    """UTF-8. Unpaired surrogates become U+FFFD, like TextEncoder in JavaScript."""
    if _SURROGATE_RE.search(text):
        text = _join_surrogates(text, "replace")
    return text.encode("utf-8")


def json_string(text: str) -> str:
    """JSON string literal, escaped exactly like ECMAScript JSON.stringify."""
    literal = json.dumps(text, ensure_ascii=False)
    if _SURROGATE_RE.search(literal):
        literal = _join_surrogates(literal, "surrogatepass")  # real pairs become one character
        literal = _SURROGATE_RE.sub(lambda m: f"\\u{ord(m[0]):04x}", literal)
    return literal


def utf16_length(text: str) -> int:
    """Length as JavaScript counts it."""
    return len(text) + sum(ord(c) > 0xFFFF for c in text)


def hex_to_bytes(value: str, length: int | None = None, name: str = "value") -> bytes:
    """Decode hex, optionally requiring an exact byte length. Raises ValueError."""
    if (
        not isinstance(value, str)
        or len(value) % 2
        or not _HEX_RE.fullmatch(value)
        or (length is not None and len(value) != length * 2)
    ):
        # Never include the value: it may be a private key.
        raise ValueError(f"{name} must be hex" if length is None else f"{name} must be {length} bytes of hex")
    return bytes.fromhex(value)


def bytes_to_hex(data: bytes) -> str:
    """Lower-case hex."""
    return bytes(data).hex()


def bytes_to_base64url(data: bytes) -> str:
    """URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64url_to_bytes(text: str) -> bytes | None:
    """Strict base64url decode. Returns None for invalid input. One or two trailing "=" are tolerated."""
    if not isinstance(text, str):
        return None
    s = re.sub(r"={1,2}\Z", "", text)
    if not _B64URL_RE.fullmatch(s) or len(s) % 4 == 1:
        return None
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        return None
