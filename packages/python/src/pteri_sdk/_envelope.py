"""Replay-protected envelopes.

An envelope binds a payload to a random nonce and a short validity window (at
most 300 s), and optionally to an audience, so a captured signature is useless
elsewhere or later. Add a nonce store to also reject repeats inside the window.
"""

from __future__ import annotations

import inspect
import json
import re
import secrets
import threading
import time
from collections.abc import Awaitable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Literal, NoReturn, Protocol, Union

from ._encoding import bytes_to_base64url, json_string, utf16_length
from ._keys import ENVELOPE_PREFIX, is_address, signer_address, verify_with_prefix
from ._signer import PteriSigner

ENVELOPE_VERSION = 1
#: Seconds.
MAX_ENVELOPE_TTL = 300
DEFAULT_ENVELOPE_TTL = 60
DEFAULT_CLOCK_SKEW = 30

_MAX_SAFE_INT = 2**53 - 1
_MAX_AUDIENCE = 256
_NONCE_RE = re.compile(r"[A-Za-z0-9_-]{16,128}")
_FIELDS = {"v", "payload", "nonce", "timestamp", "expiresAt", "audience"}

Seconds = Union[int, float, timedelta]

EnvelopeErrorCode = Literal[
    "MALFORMED",
    "UNSUPPORTED_VERSION",
    "TTL_TOO_LONG",
    "NOT_YET_VALID",
    "EXPIRED",
    "AUDIENCE_MISMATCH",
    "ADDRESS_MISMATCH",
    "BAD_SIGNATURE",
    "REPLAYED",
    "NONCE_STORE_ERROR",
]


@dataclass(frozen=True)
class Envelope:
    #: The attested text. Use json.dumps() for structured data.
    payload: str
    #: Unique per envelope, 16-128 base64url characters.
    nonce: str
    #: Issued at, Unix milliseconds.
    timestamp: int
    #: Expiry, Unix milliseconds.
    expires_at: int
    #: The service this is meant for, e.g. "api.example.com".
    audience: str | None = None
    v: int = ENVELOPE_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Wire format. `audience` is left out when None."""
        d: dict[str, Any] = {"v": self.v}
        if self.audience is not None:
            d["audience"] = self.audience
        d.update(nonce=self.nonce, timestamp=self.timestamp, expiresAt=self.expires_at, payload=self.payload)
        return d


@dataclass(frozen=True)
class SignedEnvelope:
    envelope: Envelope
    address: str
    signature: str

    def to_dict(self) -> dict[str, Any]:
        """Wire format as a dict, for `json=` arguments."""
        return {"envelope": self.envelope.to_dict(), "address": self.address, "signature": self.signature}

    def to_json(self) -> str:
        """Wire format as JSON text, ready to send."""
        return json.dumps(self.to_dict(), separators=(",", ":"))


@dataclass(frozen=True)
class VerifyEnvelopeResult:
    """Truthy only when valid, so `if verify_envelope(...)` is safe."""

    valid: bool
    #: The verified envelope. None when not valid.
    envelope: Envelope | None
    #: Who signed. When not valid this is only a claim, or None.
    signer: str | None
    #: Why it was rejected. None when valid.
    reason: EnvelopeErrorCode | None

    def __bool__(self) -> bool:
        return self.valid


class NonceStore(Protocol):
    """Remembers keys until they expire.

    check_and_set must be atomic: return True if the key was new (and is now
    stored), False if it was already there. Raising rejects the envelope with
    NONCE_STORE_ERROR. Times are Unix milliseconds.
    """

    def check_and_set(self, key: str, expires_at: int, now: int) -> bool: ...


class AsyncNonceStore(Protocol):
    """Same as NonceStore, with an async method. Use with verify_envelope_async()."""

    def check_and_set(self, key: str, expires_at: int, now: int) -> Awaitable[bool]: ...


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def _to_ms(value: Seconds) -> int:
    seconds = value.total_seconds() if isinstance(value, timedelta) else value
    return round(seconds * 1000)  # raises ValueError/OverflowError for nan/inf


def create_nonce() -> str:
    """Fresh random nonce: 16 bytes as 22 base64url characters."""
    return bytes_to_base64url(secrets.token_bytes(16))


def create_envelope(
    payload: str,
    *,
    ttl: Seconds = DEFAULT_ENVELOPE_TTL,
    audience: str | None = None,
    nonce: str | None = None,
    now_ms: int | None = None,
) -> Envelope:
    """Build an envelope without signing it. `ttl` is in seconds, up to 300."""
    if not isinstance(payload, str):
        raise TypeError("payload must be a str (use json.dumps for structured data)")
    ttl_ms = _to_ms(ttl)
    if not 1 <= ttl_ms <= MAX_ENVELOPE_TTL * 1000:
        raise ValueError(f"ttl must be more than 0 and at most {MAX_ENVELOPE_TTL} seconds")
    timestamp = _now_ms() if now_ms is None else now_ms
    envelope = Envelope(
        payload=payload,
        nonce=create_nonce() if nonce is None else nonce,
        timestamp=timestamp,
        expires_at=timestamp + ttl_ms,
        audience=audience,
    )
    problem = _check_shape(envelope)
    if problem:
        raise ValueError(f"invalid envelope: {problem}")
    return envelope


def canonicalize_envelope(envelope: Envelope) -> str:
    """The exact string that is signed: fixed key order, no whitespace, JSON.stringify escaping."""
    e = envelope
    audience = "" if e.audience is None else f',"audience":{json_string(e.audience)}'
    return (
        f'{{"v":{e.v}{audience},"nonce":{json_string(e.nonce)},"timestamp":{e.timestamp},'
        f'"expiresAt":{e.expires_at},"payload":{json_string(e.payload)}}}'
    )


def sign_envelope(
    signer: PteriSigner | str | bytes,
    payload: str,
    *,
    ttl: Seconds = DEFAULT_ENVELOPE_TTL,
    audience: str | None = None,
    nonce: str | None = None,
    now_ms: int | None = None,
) -> SignedEnvelope:
    """Create and sign an envelope. `ttl` is in seconds, up to 300.

    `signer` is a PteriSigner or a private key. Set `nonce` and `now_ms` only in tests.
    """
    s = signer if isinstance(signer, PteriSigner) else PteriSigner.from_private_key(signer)
    envelope = create_envelope(payload, ttl=ttl, audience=audience, nonce=nonce, now_ms=now_ms)
    return SignedEnvelope(envelope, s.address, s._sign_canonical_envelope(canonicalize_envelope(envelope)))


def verify_envelope(
    signed: object,
    *,
    audience: str | None = None,
    address: str | None = None,
    nonce_store: NonceStore | None = None,
    clock_skew: Seconds = DEFAULT_CLOCK_SKEW,
    max_ttl: Seconds = MAX_ENVELOPE_TTL,
    now_ms: int | None = None,
) -> VerifyEnvelopeResult:
    """Verify a signed envelope: a SignedEnvelope, a decoded JSON dict, or JSON text/bytes.

    Never raises for bad envelopes: check `.valid` and `.reason`. Pass `audience`
    and `nonce_store` on a server. `clock_skew` and `max_ttl` are in seconds.
    """
    now = _now_ms() if now_ms is None else now_ms
    skew = _to_ms(clock_skew)
    result = _verify_stateless(signed, audience, address, skew, max_ttl, now)
    if nonce_store is None or not result.valid:
        return result
    try:
        fresh = nonce_store.check_and_set(*_nonce_entry(result, skew), now)
        if inspect.isawaitable(fresh):
            # An un-awaited coroutine is truthy; accepting it would disable replay protection.
            raise TypeError("async nonce store: use verify_envelope_async()")
    except Exception:
        return _fail("NONCE_STORE_ERROR", result.signer)
    return result if fresh else _fail("REPLAYED", result.signer)


async def verify_envelope_async(
    signed: object,
    *,
    audience: str | None = None,
    address: str | None = None,
    nonce_store: AsyncNonceStore | NonceStore | None = None,
    clock_skew: Seconds = DEFAULT_CLOCK_SKEW,
    max_ttl: Seconds = MAX_ENVELOPE_TTL,
    now_ms: int | None = None,
) -> VerifyEnvelopeResult:
    """verify_envelope() for an async nonce store (a normal store works too)."""
    now = _now_ms() if now_ms is None else now_ms
    skew = _to_ms(clock_skew)
    result = _verify_stateless(signed, audience, address, skew, max_ttl, now)
    if nonce_store is None or not result.valid:
        return result
    try:
        answer = nonce_store.check_and_set(*_nonce_entry(result, skew), now)
        fresh = await answer if inspect.isawaitable(answer) else answer
    except Exception:
        return _fail("NONCE_STORE_ERROR", result.signer)
    return result if fresh else _fail("REPLAYED", result.signer)


class MemoryNonceStore:
    """Thread-safe nonce store for ONE process.

    When full it rejects new envelopes rather than forgetting old ones. With
    several processes or servers, use a shared store such as Redis.
    """

    def __init__(self, max_entries: int = 100_000) -> None:
        self._max_entries = max_entries
        self._seen: dict[str, int] = {}
        self._last_sweep = 0
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._seen)

    def check_and_set(self, key: str, expires_at: int, now: int) -> bool:
        with self._lock:
            if now - self._last_sweep >= 1000 or len(self._seen) >= self._max_entries:
                self._last_sweep = now
                self._seen = {k: exp for k, exp in self._seen.items() if exp > now}
            if self._seen.get(key, now) > now:
                return False
            if len(self._seen) >= self._max_entries:
                raise RuntimeError("nonce store is full")
            self._seen[key] = expires_at
            return True


# ── helpers ────────────────────────────────────────────────


def _fail(reason: EnvelopeErrorCode, signer: str | None = None) -> VerifyEnvelopeResult:
    return VerifyEnvelopeResult(False, None, signer, reason)


def _nonce_entry(result: VerifyEnvelopeResult, skew: int) -> tuple[str, int]:
    assert result.envelope is not None
    return f"{result.signer}:{result.envelope.nonce}", result.envelope.expires_at + skew


def _reject_constant(name: str) -> NoReturn:
    raise ValueError(f"{name} is not valid JSON")


def _decode(value: object) -> object:
    """SignedEnvelope, or JSON text/bytes, to plain data. Anything else is returned unchanged."""
    if isinstance(value, SignedEnvelope) and isinstance(value.envelope, Envelope):
        return value.to_dict()
    try:
        if isinstance(value, (bytes, bytearray)):
            value = value.decode("utf-8")
        if isinstance(value, str):
            # Python accepts NaN and Infinity by default; JSON does not.
            return json.loads(value, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return None
    return value


def _safe_int(value: object) -> int | None:
    """Integers that JavaScript represents exactly. JSON 1000, 1e3 and 1000.0 are the same number."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) <= _MAX_SAFE_INT:
        return value
    return None


def _parse_envelope(raw: Mapping[Any, Any]) -> Envelope | None:
    if not _FIELDS.issuperset(raw):
        return None
    timestamp, expires_at = _safe_int(raw.get("timestamp")), _safe_int(raw.get("expiresAt"))
    if timestamp is None or expires_at is None or ("audience" in raw and raw["audience"] is None):
        return None
    envelope = Envelope(
        payload=raw.get("payload"),  # type: ignore[arg-type]  # checked by _check_shape
        nonce=raw.get("nonce"),  # type: ignore[arg-type]
        timestamp=timestamp,
        expires_at=expires_at,
        audience=raw.get("audience"),
    )
    return None if _check_shape(envelope) else envelope


def _check_shape(e: Envelope) -> str | None:
    """The first problem, or None if the envelope is well formed."""
    if not isinstance(e.payload, str):
        return "payload must be a string"
    if not isinstance(e.nonce, str) or not _NONCE_RE.fullmatch(e.nonce):
        return "nonce must be 16-128 base64url characters"
    if type(e.timestamp) is not int or not 0 <= e.timestamp <= _MAX_SAFE_INT:
        return "timestamp must be a non-negative integer (ms)"
    if type(e.expires_at) is not int or not e.timestamp < e.expires_at <= _MAX_SAFE_INT:
        return "expires_at must be an integer after timestamp"
    if e.audience is not None and (
        not isinstance(e.audience, str) or not 1 <= utf16_length(e.audience) <= _MAX_AUDIENCE
    ):
        return f"audience must be a non-empty string up to {_MAX_AUDIENCE} characters"
    return None


def _verify_stateless(
    signed: object, audience: str | None, address: str | None, skew: int, max_ttl: Seconds, now: int
) -> VerifyEnvelopeResult:
    # The order of these checks is part of the spec: the first failure wins.
    raw = _decode(signed)
    if not isinstance(raw, Mapping) or not isinstance(raw.get("envelope"), Mapping):
        return _fail("MALFORMED")
    claimed, signature = raw.get("address"), raw.get("signature")
    if not isinstance(claimed, str) or not isinstance(signature, str):
        return _fail("MALFORMED")
    signer = signer_address(signature)
    if signer is None or not is_address(claimed.lower()):
        return _fail("MALFORMED", signer)
    if _safe_int(raw["envelope"].get("v")) != ENVELOPE_VERSION:
        return _fail("UNSUPPORTED_VERSION", signer)
    e = _parse_envelope(raw["envelope"])
    if e is None:
        return _fail("MALFORMED", signer)

    if e.expires_at - e.timestamp > min(_to_ms(max_ttl), MAX_ENVELOPE_TTL * 1000):
        return _fail("TTL_TOO_LONG", signer)
    if e.timestamp > now + skew:
        return _fail("NOT_YET_VALID", signer)
    if now - skew >= e.expires_at:
        return _fail("EXPIRED", signer)
    if audience is not None and e.audience != audience:
        return _fail("AUDIENCE_MISMATCH", signer)
    if address is not None and address.lower() != claimed.lower():
        return _fail("ADDRESS_MISMATCH", signer)
    if not verify_with_prefix(ENVELOPE_PREFIX, claimed, canonicalize_envelope(e), signature):
        return _fail("BAD_SIGNATURE", signer)
    return VerifyEnvelopeResult(True, e, signer, None)
