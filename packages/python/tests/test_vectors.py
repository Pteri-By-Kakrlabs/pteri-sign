"""The same vectors every Pteri SDK must reproduce exactly (packages/sdk/test)."""

import json
from pathlib import Path

import pytest

import pteri_sdk as pteri

SHARED = Path(__file__).resolve().parents[2] / "sdk" / "test"
VECTORS = json.loads((SHARED / "vectors.json").read_text(encoding="utf-8"))
ENVELOPES = json.loads((SHARED / "envelope-vectors.json").read_text(encoding="utf-8"))


def test_frozen_constants():
    assert VECTORS["messagePrefix"] == pteri.MESSAGE_PREFIX
    assert VECTORS["coinType"] == pteri.PTERI_COIN_TYPE
    assert ENVELOPES["envelopePrefix"] == pteri.ENVELOPE_PREFIX


@pytest.mark.parametrize("v", VECTORS["mnemonicWallets"])
def test_mnemonic_wallets(v):
    options = {k: v[k] for k in ("passphrase", "account", "index")}
    w = pteri.wallet_from_mnemonic(v["mnemonic"], **options)
    assert (w.private_key, w.public_key, w.address, w.path) == (
        v["privateKey"], v["publicKey"], v["address"], v["path"],
    )  # fmt: skip
    signer = pteri.PteriSigner.from_mnemonic(v["mnemonic"], **options)
    assert (signer.public_key, signer.address, signer.path) == (v["publicKey"], v["address"], v["path"])
    for s in v["signatures"]:
        assert signer.sign_message(s["message"]) == s["signature"]
        assert pteri.sign_message(v["privateKey"], s["message"]) == s["signature"]
        assert pteri.verify_message(v["address"], s["message"], s["signature"])


@pytest.mark.parametrize("v", VECTORS["privateKeyWallets"])
def test_private_key_wallets(v):
    w = pteri.wallet_from_private_key(v["privateKey"])
    assert (w.private_key, w.public_key, w.address) == (v["privateKey"], v["publicKey"], v["address"])
    for s in v["signatures"]:
        assert pteri.sign_message(v["privateKey"], s["message"]) == s["signature"]


@pytest.mark.parametrize("v", ENVELOPES["cases"], ids=lambda v: v["name"])
def test_envelopes(v):
    e = v["signed"]["envelope"]
    signed = pteri.sign_envelope(
        v["privateKey"],
        e["payload"],
        nonce=e["nonce"],
        now_ms=e["timestamp"],
        ttl=(e["expiresAt"] - e["timestamp"]) / 1000,
        audience=e.get("audience"),
    )
    assert pteri.canonicalize_envelope(signed.envelope) == v["canonical"]
    assert signed.to_dict() == v["signed"]
    for wire in (v["signed"], json.dumps(v["signed"]), signed, signed.to_json().encode()):
        r = pteri.verify_envelope(wire, now_ms=v["verifyAt"], audience=e.get("audience"))
        assert r.valid and r.signer == v["signed"]["address"]
