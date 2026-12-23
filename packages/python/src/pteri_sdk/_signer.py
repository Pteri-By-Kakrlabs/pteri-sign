from __future__ import annotations

import secrets
from typing import NoReturn

from ._keys import (
    ENVELOPE_PREFIX,
    MESSAGE_PREFIX,
    MessageInput,
    address_from_public_key,
    load_private_key,
    sign_with_key,
)
from ._wallet import private_key_from_mnemonic


class PteriSigner:
    """A signing identity. Create it with from_mnemonic(), from_private_key() or generate().

    The private key is kept out of repr(), attributes and pickles, so it is not
    leaked by accident. Code in the same process could still reach it.
    """

    __slots__ = ("__key", "__public_key", "__address", "__path")

    def __init__(self, private_key: str | bytes, *, path: str | None = None) -> None:
        self.__key, self.__public_key = load_private_key(private_key)
        self.__address = address_from_public_key(self.__public_key)
        self.__path = path

    @classmethod
    def from_private_key(cls, private_key: str | bytes) -> PteriSigner:
        """From 64 hex characters or 32 bytes."""
        return cls(private_key)

    @classmethod
    def from_mnemonic(
        cls, mnemonic: str, *, passphrase: str = "", account: int = 0, index: int = 0
    ) -> PteriSigner:
        """From a seed phrase. Raises ValueError if the phrase is invalid."""
        key, path = private_key_from_mnemonic(mnemonic, passphrase, account, index)
        return cls(key, path=path)

    @classmethod
    def generate(cls) -> PteriSigner:
        """A temporary random signer. It cannot be backed up."""
        return cls(secrets.token_bytes(32))

    @property
    def address(self) -> str:
        """"pt" + 40 hex characters."""
        return self.__address

    @property
    def public_key(self) -> str:
        """64 hex characters."""
        return self.__public_key.hex()

    @property
    def path(self) -> str | None:
        """Derivation path, if created from a seed phrase."""
        return self.__path

    def sign_message(self, message: MessageInput) -> str:
        """Sign text or bytes. Returns a 128-character signature."""
        return sign_with_key(self.__key, self.__public_key, MESSAGE_PREFIX, message)

    def _sign_canonical_envelope(self, canonical: str) -> str:
        return sign_with_key(self.__key, self.__public_key, ENVELOPE_PREFIX, canonical)

    def __repr__(self) -> str:
        return f"PteriSigner(address={self.address!r}, path={self.path!r})"

    def __reduce__(self) -> NoReturn:
        raise TypeError("PteriSigner cannot be pickled or copied")
