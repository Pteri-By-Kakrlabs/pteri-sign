"""BIP39 seed phrases (English): https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki"""

from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata

from ._encoding import utf8
from ._wordlist import ENGLISH_WORDLIST, WORDLIST_SHA256

if hashlib.sha256(("\n".join(ENGLISH_WORDLIST) + "\n").encode()).hexdigest() != WORDLIST_SHA256:
    raise RuntimeError("BIP39 wordlist integrity check failed")

_WORD_INDEX = {word: i for i, word in enumerate(ENGLISH_WORDLIST)}
# The characters JavaScript treats as whitespace, so every SDK normalises alike.
_SPACES = "\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_SPACE_RE = re.compile(f"[{_SPACES}]+")


def normalize_mnemonic(mnemonic: str) -> str:
    """NFKD, trimmed, lower-case, single spaces."""
    text = unicodedata.normalize("NFKD", mnemonic).lower()
    return _SPACE_RE.sub(" ", text).strip(" ")


def generate_mnemonic(words: int = 24) -> str:
    """New random seed phrase of 24 words (256-bit) or 12 words (128-bit)."""
    if words not in (12, 24):
        raise ValueError("words must be 12 or 24")
    return entropy_to_mnemonic(secrets.token_bytes(16 if words == 12 else 32))


def entropy_to_mnemonic(entropy: bytes) -> str:
    """Entropy (16, 20, 24, 28 or 32 bytes) to words."""
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise ValueError("entropy must be 16, 20, 24, 28 or 32 bytes")
    checksum_bits = len(entropy) // 4
    checksum = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_bits)
    value = int.from_bytes(entropy, "big") << checksum_bits | checksum
    count = (len(entropy) * 8 + checksum_bits) // 11
    return " ".join(ENGLISH_WORDLIST[value >> 11 * i & 0x7FF] for i in reversed(range(count)))


def mnemonic_to_entropy(mnemonic: str) -> bytes | None:
    """Words to entropy, or None if a word is unknown or the checksum is wrong."""
    words = normalize_mnemonic(mnemonic).split(" ")
    if len(words) not in (12, 15, 18, 21, 24):
        return None
    value = 0
    for word in words:
        index = _WORD_INDEX.get(word)
        if index is None:
            return None
        value = value << 11 | index
    checksum_bits = len(words) // 3
    entropy = (value >> checksum_bits).to_bytes(checksum_bits * 4, "big")
    expected = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_bits)
    return entropy if value & ((1 << checksum_bits) - 1) == expected else None


def is_valid_mnemonic(mnemonic: str) -> bool:
    """True if every word is in the BIP39 English list and the checksum matches."""
    return isinstance(mnemonic, str) and mnemonic_to_entropy(mnemonic) is not None


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Seed phrase and optional passphrase to the 64-byte BIP39 seed.

    Does not check the words, matching the BIP39 spec; wallet_from_mnemonic() does.
    """
    salt = utf8("mnemonic" + unicodedata.normalize("NFKD", passphrase))
    return hashlib.pbkdf2_hmac("sha512", utf8(normalize_mnemonic(mnemonic)), salt, 2048, 64)
