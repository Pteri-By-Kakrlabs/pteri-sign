"""Ed25519 keys, addresses and the Pteri signature format.

address   = "pt" + hex(SHA-256(public_key))[:40]
digest    = SHA-256(prefix + message)
signature = base64url(public_key[32] + Ed25519(private_key, digest)[64])

Ed25519 cannot recover a public key from a signature, so it is embedded.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import NamedTuple, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ._encoding import base64url_to_bytes, bytes_to_base64url, hex_to_bytes, utf8

MESSAGE_PREFIX = "Pteri Signed Message:\n"
# A different prefix, so a plain message signature can never pass as an envelope.
ENVELOPE_PREFIX = "Pteri Signed Envelope:\n"
ADDRESS_PREFIX = "pt"
SIGNATURE_BYTES = 96

_ADDRESS_RE = re.compile(r"pt[0-9a-f]{40}")

MessageInput = Union[str, bytes, bytearray, memoryview]


@dataclass(frozen=True)
class Wallet:
    """A key pair as hex text. The private key is left out of repr()."""

    private_key: str = field(repr=False)
    public_key: str
    address: str


class ParsedSignature(NamedTuple):
    public_key: bytes
    signature: bytes


def is_address(value: object) -> bool:
    """True for "pt" + 40 lower-case hex characters. Checks the format only."""
    return isinstance(value, str) and _ADDRESS_RE.fullmatch(value) is not None


def address_from_public_key(public_key: str | bytes) -> str:
    """Address for a public key (64 hex characters or 32 bytes)."""
    return ADDRESS_PREFIX + hashlib.sha256(_key_bytes(public_key, "public_key")).hexdigest()[:40]


def _key_bytes(key: str | bytes, name: str) -> bytes:
    if isinstance(key, str):
        return hex_to_bytes(key, 32, name)
    if not isinstance(key, (bytes, bytearray, memoryview)) or len(bytes(key)) != 32:
        raise ValueError(f"{name} must be 32 bytes or 64 hex characters")
    return bytes(key)


def load_private_key(private_key: str | bytes) -> tuple[Ed25519PrivateKey, bytes]:
    key = Ed25519PrivateKey.from_private_bytes(_key_bytes(private_key, "private_key"))
    return key, key.public_key().public_bytes_raw()


def _digest(prefix: str, message: MessageInput) -> bytes:
    if isinstance(message, str):
        body = utf8(message)
    elif isinstance(message, (bytes, bytearray, memoryview)):
        body = bytes(message)
    else:
        raise TypeError("message must be str or bytes")
    return hashlib.sha256(prefix.encode() + body).digest()


def sign_with_key(key: Ed25519PrivateKey, public_key: bytes, prefix: str, message: MessageInput) -> str:
    return bytes_to_base64url(public_key + key.sign(_digest(prefix, message)))


def verify_with_prefix(prefix: str, address: str, message: MessageInput, signature: str) -> bool:
    try:
        parsed = parse_signature(signature)
        if parsed is None or address_from_public_key(parsed.public_key) != address.lower():
            return False
        Ed25519PublicKey.from_public_bytes(parsed.public_key).verify(parsed.signature, _digest(prefix, message))
        return True
    except Exception:  # InvalidSignature, or any malformed input
        return False


def wallet_from_private_key(private_key: str | bytes) -> Wallet:
    """Rebuild a wallet from a private key (64 hex characters or 32 bytes)."""
    raw = _key_bytes(private_key, "private_key")
    _, public_key = load_private_key(raw)
    return Wallet(raw.hex(), public_key.hex(), address_from_public_key(public_key))


def sign_message(private_key: str | bytes, message: MessageInput) -> str:
    """Sign text or bytes. Returns a 128-character signature. Prefer PteriSigner."""
    key, public_key = load_private_key(private_key)
    return sign_with_key(key, public_key, MESSAGE_PREFIX, message)


def verify_message(address: str, message: MessageInput, signature: str) -> bool:
    """True only if `address` signed exactly `message`. Never raises: bad input is False."""
    return verify_with_prefix(MESSAGE_PREFIX, address, message, signature)


def parse_signature(signature: str) -> ParsedSignature | None:
    """Split a signature into public key and raw Ed25519 signature, or None if malformed."""
    raw = base64url_to_bytes(signature)
    if raw is None or len(raw) != SIGNATURE_BYTES:
        return None
    return ParsedSignature(raw[:32], raw[32:])


def signer_address(signature: str) -> str | None:
    """Address embedded in a signature, NOT verified. None if malformed."""
    parsed = parse_signature(signature)
    return address_from_public_key(parsed.public_key) if parsed else None
