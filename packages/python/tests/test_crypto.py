import copy
import pickle

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import pteri_sdk as pteri

PHRASE = "abandon " * 11 + "about"

# Official BIP39 vectors (trezor/python-mnemonic), passphrase "TREZOR".
BIP39 = [
    ("00" * 16, PHRASE, "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"),
    ("7f" * 16, "legal winner thank year wave sausage worth useful legal winner thank yellow", "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607"),
    ("ff" * 16, "zoo " * 11 + "wrong", "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069"),
    ("00" * 24, "abandon " * 17 + "agent", "035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa"),
    ("00" * 32, "abandon " * 23 + "art", "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"),
    ("ff" * 32, "zoo " * 23 + "vote", "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad"),
    ("9e885d952ad362caeb4efe34a8e91bd2", "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic", "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028"),
]  # fmt: skip


@pytest.mark.parametrize(("entropy", "mnemonic", "seed"), BIP39)
def test_bip39_official_vectors(entropy, mnemonic, seed):
    assert pteri.entropy_to_mnemonic(bytes.fromhex(entropy)) == mnemonic
    assert pteri.mnemonic_to_entropy(mnemonic).hex() == entropy
    assert pteri.mnemonic_to_seed(mnemonic, "TREZOR").hex() == seed


@pytest.mark.parametrize(
    ("path", "key"),
    [
        ([], "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"),
        ([0], "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"),
        ([0, 1], "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2"),
    ],
)
def test_slip10_official_vector_1(path, key):
    assert pteri.slip10_derive_ed25519(bytes(range(16)), path).hex() == key


@pytest.mark.parametrize("index", [-1, 0x80000000, 1.5, True, "0"])
def test_slip10_rejects_bad_indices(index):
    with pytest.raises(ValueError):
        pteri.slip10_derive_ed25519(bytes(16), [index])


def test_generated_phrases():
    assert len(pteri.generate_mnemonic().split()) == 24
    assert len(pteri.generate_mnemonic(12).split()) == 12
    for _ in range(50):
        assert pteri.is_valid_mnemonic(pteri.generate_mnemonic())
    with pytest.raises(ValueError):
        pteri.generate_mnemonic(15)


def test_phrase_spacing_and_case_do_not_matter():
    messy = "  " + PHRASE.upper().replace(" ", " \u3000\n") + "\t"
    assert pteri.wallet_from_mnemonic(messy) == pteri.wallet_from_mnemonic(PHRASE)


def test_passphrase_account_and_index_change_the_wallet():
    options = [{}, {"passphrase": "x"}, {"account": 1}, {"index": 1}]
    assert len({pteri.wallet_from_mnemonic(PHRASE, **o).address for o in options}) == 4


@pytest.mark.parametrize("bad", ["", "hello world", PHRASE.replace("about", "abandon"), PHRASE + "t", None])
def test_bad_phrases(bad):
    assert not pteri.is_valid_mnemonic(bad)
    if bad is not None:
        with pytest.raises(ValueError, match="Invalid BIP39"):
            pteri.PteriSigner.from_mnemonic(bad)


@pytest.fixture
def alice():
    return pteri.generate_wallet()


def test_sign_and_verify(alice):
    assert pteri.is_address(alice.address)
    assert not pteri.is_address(alice.address + "\n")
    sig = pteri.sign_message(alice.private_key, "hello")
    assert len(sig) == 128
    assert pteri.verify_message(alice.address, "hello", sig)
    assert pteri.verify_message(alice.address, b"hello", sig)
    assert pteri.verify_message(alice.address.upper(), "hello", sig)
    assert pteri.signer_address(sig) == alice.address


def test_tampering_is_rejected(alice):
    bob = pteri.generate_wallet()
    sig = pteri.sign_message(alice.private_key, "pay 1")
    assert not pteri.verify_message(alice.address, "pay 100", sig)
    assert not pteri.verify_message(bob.address, "pay 1", sig)
    raw = pteri.base64url_to_bytes(sig)
    swapped = pteri.bytes_to_base64url(bytes.fromhex(bob.public_key) + raw[32:])
    assert not pteri.verify_message(bob.address, "pay 1", swapped)
    for i in (0, 31, 32, 95):
        flipped = bytearray(raw)
        flipped[i] ^= 1
        assert not pteri.verify_message(alice.address, "pay 1", pteri.bytes_to_base64url(bytes(flipped)))


def test_raw_ed25519_signature_is_rejected(alice):
    raw = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(alice.private_key)).sign(b"msg")
    forged = pteri.bytes_to_base64url(bytes.fromhex(alice.public_key) + raw)
    assert not pteri.verify_message(alice.address, "msg", forged)


@pytest.mark.parametrize("sig", ["", "junk", "!" * 128, "é" * 128, None, 5, b"x" * 128])
def test_garbage_never_raises(alice, sig):
    assert pteri.verify_message(alice.address, "msg", sig) is False
    assert pteri.verify_message(None, None, sig) is False
    assert pteri.signer_address(sig) is None


@pytest.mark.parametrize("key", ["abc", "zz" * 32, b"short", None, "a" * 63 + "\n"])
def test_bad_private_keys_raise_without_echoing_the_key(key):
    with pytest.raises(ValueError, match="private_key must be 32 bytes") as err:
        pteri.sign_message(key, "x")
    assert str(key) not in str(err.value)


def test_secrets_stay_out_of_repr_and_pickle(alice):
    signer = pteri.PteriSigner.from_private_key(alice.private_key)
    assert signer.sign_message("x") == pteri.sign_message(alice.private_key, "x")
    assert alice.private_key not in repr(alice) + repr(signer)
    assert alice.private_key not in repr(pteri.wallet_from_mnemonic(PHRASE))
    with pytest.raises(TypeError):
        pickle.dumps(signer)
    with pytest.raises(TypeError):
        copy.copy(signer)
    with pytest.raises(AttributeError):
        signer.address = "pt"
