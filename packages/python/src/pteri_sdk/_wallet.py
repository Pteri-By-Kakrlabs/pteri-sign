"""Wallets from seed phrases, using SLIP-0010 derivation for Ed25519."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Sequence
from dataclasses import dataclass

from ._bip39 import mnemonic_to_entropy, mnemonic_to_seed
from ._keys import Wallet, wallet_from_private_key

#: Frozen permanently: changing it would change every derived address.
PTERI_COIN_TYPE = 7337
_HARDENED = 0x80000000


@dataclass(frozen=True)
class MnemonicWallet(Wallet):
    path: str


def slip10_derive_ed25519(seed: bytes, path: Sequence[int]) -> bytes:
    """32-byte Ed25519 private key for `path`. Every index is hardened automatically."""
    node = hmac.digest(b"ed25519 seed", seed, "sha512")
    for index in path:
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < _HARDENED:
            raise ValueError(f"invalid path index: {index!r}")
        node = hmac.digest(node[32:], b"\0" + node[:32] + (index | _HARDENED).to_bytes(4, "big"), "sha512")
    return node[:32]


def derivation_path(account: int = 0, index: int = 0) -> list[int]:
    return [44, PTERI_COIN_TYPE, account, 0, index]


def format_path(path: Sequence[int]) -> str:
    return "m/" + "/".join(f"{i}'" for i in path)


def private_key_from_mnemonic(mnemonic: str, passphrase: str, account: int, index: int) -> tuple[bytes, str]:
    if mnemonic_to_entropy(mnemonic) is None:
        raise ValueError("Invalid BIP39 mnemonic (bad word or checksum)")
    path = derivation_path(account, index)
    return slip10_derive_ed25519(mnemonic_to_seed(mnemonic, passphrase), path), format_path(path)


def wallet_from_mnemonic(
    mnemonic: str, *, passphrase: str = "", account: int = 0, index: int = 0
) -> MnemonicWallet:
    """Wallet for a seed phrase. Raises ValueError if the phrase is invalid."""
    key, path = private_key_from_mnemonic(mnemonic, passphrase, account, index)
    w = wallet_from_private_key(key)
    return MnemonicWallet(w.private_key, w.public_key, w.address, path)


def generate_wallet() -> Wallet:
    """New random wallet with no seed phrase."""
    return wallet_from_private_key(secrets.token_bytes(32))
