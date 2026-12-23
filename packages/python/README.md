# pteri-sdk

Sign messages and verify signatures in Python. Works on **Windows, macOS and Linux**.

- **Sign:** prove that a person, server or AI agent approved an exact piece of text.
- **Verify:** check it anywhere, with no account, database or network request.
- **Envelopes:** signatures that expire in 5 minutes or less and can be limited to one use.
- **Compatible:** sign in Python and verify in the JavaScript SDK, or the other way round.

**Contents:** [Where do I run this?](#where-do-i-run-this) · [Quick start](#quick-start) ·
[Which function?](#which-function-do-i-need) · [Recipes](#recipes) ·
[Protect an API](#protect-an-api-with-envelopes) · [API reference](#api-reference) ·
[Troubleshooting](#troubleshooting) · [Signature format](#signature-format)

---

## Where do I run this?

This is a **library**: you import it in your own Python code. It has no command of its own.
To sign from a terminal, use [`@pteri/cli`](https://www.npmjs.com/package/@pteri/cli).

| Part | Where it belongs |
|---|---|
| **Signing** | Wherever the key's owner is: the user's device, or your agent or server if it signs as itself |
| **Verifying** | Anywhere, usually your server. It needs no secrets. |

Do not send a user's seed phrase to your server. Send only the address, message and signature.

### Words used on this page

| Word | Meaning | Share it? |
|---|---|---|
| **Seed phrase** (mnemonic) | 12 or 24 words that *are* the wallet | **Never** |
| **Private key** | Signs messages; made from the seed phrase | **Never** |
| **Address** | Public identity: `pt` + 40 characters | Yes |
| **Signature** | 128 characters proving that an address signed a message | Yes |
| **Envelope** | A signed message with an expiry time and a unique ID | Yes, with its intended recipient |

---

## Quick start

You need **Python 3.10 or newer**, from [python.org](https://www.python.org/downloads/).

**1. Create a folder and a virtual environment, and install**

**Windows (PowerShell)**

```powershell
mkdir pteri-demo
cd pteri-demo
py -m venv .venv
.venv\Scripts\python -m pip install pteri-sdk
```

**Windows (Command Prompt)**

```bat
mkdir pteri-demo
cd pteri-demo
py -m venv .venv
.venv\Scripts\python -m pip install pteri-sdk
```

**macOS / Linux**

```bash
mkdir pteri-demo
cd pteri-demo
python3 -m venv .venv
.venv/bin/python -m pip install pteri-sdk
```

**2. Create a file called `demo.py`** (not `pteri_sdk.py`, which would hide the library)

```python
from pteri_sdk import PteriSigner, generate_mnemonic, verify_message

# Create a wallet. In a real app, show the phrase to the user once so they can write it down.
phrase = generate_mnemonic()
signer = PteriSigner.from_mnemonic(phrase)
print("address:  ", signer.address)

# Sign
message = "I approve invoice #42"
signature = signer.sign_message(message)
print("signature:", signature)

# Verify: needs only the address, message and signature
print("original: ", verify_message(signer.address, message, signature))
print("changed:  ", verify_message(signer.address, "I approve invoice #43", signature))
```

**3. Run it**

Windows: `.venv\Scripts\python demo.py`
macOS / Linux: `.venv/bin/python demo.py`

```text
address:   pt…
signature: …
original:  True
changed:   False
```

---

## Which function do I need?

| I want to… | Use |
|---|---|
| Create a new wallet | `generate_mnemonic()`, then `PteriSigner.from_mnemonic()` |
| Load an existing wallet | `PteriSigner.from_mnemonic(phrase)` |
| Make a temporary key for tests | `PteriSigner.generate()` |
| Prove someone agreed to a text, with no expiry | `signer.sign_message()` and `verify_message()` |
| Authorise an **action** (API call, payment, deploy) | `sign_envelope()` and `verify_envelope()` |
| Accept each request only once | `verify_envelope()` with a `nonce_store` |
| Check that text looks like an address | `is_address(text)` |

---

## Recipes

### Load a wallet from an environment variable

```python
import os
from pteri_sdk import PteriSigner

signer = PteriSigner.from_mnemonic(os.environ["PTERI_MNEMONIC"])
print(signer.address)
```

Set the variable in the same terminal first. The terminal asks for the phrase, so it is
not saved in your command history:

| Shell | Command |
|---|---|
| PowerShell | `$env:PTERI_MNEMONIC = Read-Host "Seed phrase"` |
| Command Prompt | `set /p PTERI_MNEMONIC=Seed phrase: ` |
| macOS / Linux | `printf 'Seed phrase: '; read -rs PTERI_MNEMONIC; echo; export PTERI_MNEMONIC` |

The SDK never reads environment variables or `.env` files itself. You pass the phrase in.

### Several addresses from one seed phrase

```python
first = PteriSigner.from_mnemonic(phrase, index=0)
second = PteriSigner.from_mnemonic(phrase, index=1)
extra = PteriSigner.from_mnemonic(phrase, passphrase="my extra secret")
```

These are three unrelated addresses. A wrong passphrase gives a different address, not an error.

### Sign structured data

Sign text, and send that **same text**. Building the JSON again can change it and break the signature.

```python
import json

message = json.dumps({"invoice": 42, "approved": True})
signature = signer.sign_message(message)
# send signer.address, message and signature
```

### Sign a file

```python
from pathlib import Path

signature = signer.sign_message(Path("contract.pdf").read_bytes())
```

### Verify a signature made in JavaScript

Nothing special is needed. This one was made with `@pteri/sdk`:

```python
from pteri_sdk import verify_message

assert verify_message(
    "ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9",
    "I approve invoice #42",
    "aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y8t2DnOsDLaj8uEohKwfmGry4GRpeCZPmcpDK9OcwUluJCvqetPYY2d_jqS8IMR2-yP0RqnnR4TtlcZVuZM3bAI",
)
```

---

## Protect an API with envelopes

A plain signature never expires, so someone who copies it can send it again. An
envelope has a short lifetime, can name the service it is for, and has a unique ID (a
*nonce*) so your server can reject repeats.

### Flask

Install with `python -m pip install flask requests`.

**`server.py`**

```python
import json
from flask import Flask, jsonify, request
from pteri_sdk import MemoryNonceStore, verify_envelope

# The addresses allowed to call this API. This one is the public test wallet.
ALLOWED = {"ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9"}
nonce_store = MemoryNonceStore()  # create once, not once per request

app = Flask(__name__)


@app.post("/do")
def do():
    result = verify_envelope(request.get_data(), audience="api.example.com", nonce_store=nonce_store)
    if not result.valid:
        return jsonify(error=result.reason), 401

    # A valid signature says WHO is asking. You decide whether they are ALLOWED.
    if result.signer not in ALLOWED:
        return jsonify(error="NOT_ALLOWED"), 403

    return jsonify(ok=True, action=json.loads(result.envelope.payload))


if __name__ == "__main__":
    app.run(port=3000)
```

**`client.py`**

```python
import json
import requests
from pteri_sdk import PteriSigner, sign_envelope

# Public test wallet. Never use it for anything real.
signer = PteriSigner.from_mnemonic("abandon " * 11 + "about")

signed = sign_envelope(
    signer,
    json.dumps({"action": "transfer", "amount": 5}),
    audience="api.example.com",  # must match the server
    ttl=60,                      # seconds
)

for _ in range(2):
    r = requests.post("http://localhost:3000/do", json=signed.to_dict())
    print(r.status_code, r.json())
```

Run `server.py` in one terminal and `client.py` in another. The second, identical request is refused:

```text
200 {'action': {'action': 'transfer', 'amount': 5}, 'ok': True}
401 {'error': 'REPLAYED'}
```

### FastAPI

Install with `python -m pip install fastapi uvicorn`. Save as `api.py` and run
`python -m uvicorn api:app --port 3000`. The same `client.py` works.

```python
import json
from typing import Any
from fastapi import Body, FastAPI, HTTPException
from pteri_sdk import MemoryNonceStore, verify_envelope

ALLOWED = {"ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9"}
nonce_store = MemoryNonceStore()
app = FastAPI()


@app.post("/do")
def do(signed: Any = Body()):
    result = verify_envelope(signed, audience="api.example.com", nonce_store=nonce_store)
    if not result.valid:
        raise HTTPException(401, result.reason)
    if result.signer not in ALLOWED:
        raise HTTPException(403, "NOT_ALLOWED")
    return {"ok": True, "action": json.loads(result.envelope.payload)}
```

### Checklist for your server

- **Check who signed.** Anyone can create a wallet, so `valid` alone does not mean "allowed".
- **Pass `audience`**, or an envelope made for another service is accepted.
- **Pass `nonce_store`**, or the same envelope works repeatedly until it expires.
- **Read `result.envelope.payload`**, not a separate unsigned copy of the data.

### More than one process or server

`MemoryNonceStore` remembers only within one process. Gunicorn or Uvicorn with several
workers is several processes, so share the memory. Example with the `redis` package:

```python
class RedisNonceStore:
    def __init__(self, client):
        self.client = client

    def check_and_set(self, key, expires_at, now):
        # Return True if the key is new, False if it was seen before. Times are in ms.
        return bool(self.client.set(f"pteri:{key}", 1, px=max(1, expires_at - now), nx=True))
```

The check and the save must be one atomic operation. If the store raises, the envelope
is rejected with `NONCE_STORE_ERROR`.

With an async client such as `redis.asyncio`, make `check_and_set` an `async def` that
awaits `self.client.set(…)`, and call `await verify_envelope_async(…)`.

### Why an envelope was rejected

| `result.reason` | Meaning | What to do |
|---|---|---|
| `MALFORMED` | Not a complete signed envelope | Send everything from `to_dict()` or `to_json()` |
| `UNSUPPORTED_VERSION` | Unknown envelope version | Update the SDK |
| `TTL_TOO_LONG` | Lifetime is above the limit | Use a shorter `ttl` |
| `NOT_YET_VALID` | Created in the future | Fix the clock on one of the computers |
| `EXPIRED` | Too old | Sign a new one |
| `AUDIENCE_MISMATCH` | Made for another service | Use the same `audience` on both sides |
| `ADDRESS_MISMATCH` | Not the signer you required | Check the `address` argument |
| `BAD_SIGNATURE` | Changed after signing | Do not edit the envelope |
| `REPLAYED` | Already used | Sign a new one for each request |
| `NONCE_STORE_ERROR` | The nonce store failed or is full | Check your store. An async store needs `verify_envelope_async`. |

---

## API reference

Everything is imported from `pteri_sdk`. Type hints are included.

### `PteriSigner`

| Create with | Notes |
|---|---|
| `PteriSigner.from_mnemonic(phrase, *, passphrase="", account=0, index=0)` | `ValueError` if the phrase is invalid |
| `PteriSigner.from_private_key(key)` | 64 hex characters or 32 bytes |
| `PteriSigner.generate()` | Random and temporary: it cannot be backed up |

| Member | Notes |
|---|---|
| `address` | `pt` + 40 hex characters |
| `public_key` | 64 hex characters |
| `path` | Derivation path, or `None` |
| `sign_message(message)` | `message` is `str` or `bytes`. Returns a 128-character signature. |

### Messages

| Function | Returns |
|---|---|
| `verify_message(address, message, signature)` | `True` or `False`. Never raises. |
| `sign_message(private_key, message)` | Signature. Prefer `PteriSigner`. |
| `signer_address(signature)` | Address inside a signature, **not verified**, or `None` |
| `parse_signature(signature)` | `(public_key, signature)` as bytes, or `None` |

### Envelopes

**`sign_envelope(signer, payload, *, ttl=60, audience=None)`** returns a `SignedEnvelope`.
`signer` is a `PteriSigner` or a private key. `payload` must be a `str`. `ttl` is in
**seconds** (or a `timedelta`), up to 300.

A `SignedEnvelope` has `envelope`, `address`, `signature`, `to_dict()` and `to_json()`.

**`verify_envelope(signed, *, …)`** accepts a decoded `dict`, JSON text or bytes, or a
`SignedEnvelope`. A bad envelope never raises.

| Argument | Default | Meaning |
|---|---|---|
| `audience` | not checked | Require this exact audience |
| `address` | not checked | Require this signer |
| `nonce_store` | none | Accept each envelope only once |
| `clock_skew` | `30` | Allowed clock difference in seconds. Also extends acceptance past expiry. |
| `max_ttl` | `300` | Reject lifetimes longer than this, in seconds |

It returns a `VerifyEnvelopeResult`, which is truthy only when valid:

| Field | When valid | When not valid |
|---|---|---|
| `valid` | `True` | `False` |
| `envelope` | `payload`, `nonce`, `timestamp`, `expires_at`, `audience`, `v` | `None` |
| `signer` | Address that signed | *Claimed* address or `None`. Do not trust it. |
| `reason` | `None` | A code from the table above |

`timestamp` and `expires_at` are Unix **milliseconds**.

- **`verify_envelope_async(…)`**: the same, for nonce stores with an async method.
- **`MemoryNonceStore(max_entries=100_000)`**: thread-safe store for one process. When full, it rejects new envelopes.
- **`create_envelope`**, **`canonicalize_envelope`**, **`create_nonce`**: the lower-level parts.
- **`nonce=`** (when signing) and **`now_ms=`** replace the random ID and the clock. Use them only in tests.

### Wallets and seed phrases

| Function | Returns |
|---|---|
| `generate_mnemonic(words=24)` | New seed phrase of 24 or 12 words |
| `is_valid_mnemonic(phrase)` | `True` or `False` |
| `wallet_from_mnemonic(phrase, *, passphrase="", account=0, index=0)` | `MnemonicWallet`: `private_key`, `public_key`, `address`, `path` |
| `wallet_from_private_key(key)` | `Wallet`: `private_key`, `public_key`, `address` |
| `generate_wallet()` | `Wallet` with a new random key and no seed phrase |
| `address_from_public_key(key)` | Address |
| `is_address(value)` | `True` for `pt` + 40 lower-case hex characters. Checks the format only. |

Wallets hold the private key as text (hidden when printed). Use `PteriSigner` unless you need that.

### Low-level helpers

- **Seed phrases:** `mnemonic_to_seed`, `mnemonic_to_entropy`, `entropy_to_mnemonic`, `normalize_mnemonic`
- **Derivation:** `slip10_derive_ed25519`, `derivation_path`, `format_path`
- **Encoding:** `hex_to_bytes`, `bytes_to_hex`, `bytes_to_base64url`, `base64url_to_bytes`
- **Constants:** `PTERI_COIN_TYPE`, `ADDRESS_PREFIX`, `MESSAGE_PREFIX`, `ENVELOPE_PREFIX`, `SIGNATURE_BYTES`, `ENVELOPE_VERSION`, and in seconds `MAX_ENVELOPE_TTL`, `DEFAULT_ENVELOPE_TTL`, `DEFAULT_CLOCK_SKEW`
- **Types:** `Envelope`, `EnvelopeErrorCode`, `NonceStore`, `AsyncNonceStore`, `MessageInput`, `ParsedSignature`

### If you know the JavaScript SDK

Names are the same in `snake_case`. The differences: nothing needs `await`; times you pass in
(`ttl`, `clock_skew`, `max_ttl`) are in **seconds**, not milliseconds; and errors are
`ValueError` or `TypeError`.

---

## Troubleshooting

**`No module named 'pteri_sdk'`**
You are running a different Python from the one you installed into. Use the `.venv` Python
as shown in the [Quick start](#quick-start). The package is installed as `pteri-sdk` and imported as `pteri_sdk`.

**`cannot import name … from 'pteri_sdk'`**
One of your own files is called `pteri_sdk.py`. Rename it.

**`error: externally-managed-environment`** (Linux, Homebrew)
Create a virtual environment as shown above.

**`py` is not recognized / `python` opens the Microsoft Store** (Windows)
Install Python from [python.org](https://www.python.org/downloads/), then reopen the terminal.

**`No matching distribution found for pteri-sdk`**
Check `python --version`: it must be 3.10 or newer.

**`verify_message` returns `False` unexpectedly**
The message must be identical, including spaces, line endings and JSON formatting. Python's
`json.dumps` adds spaces that JavaScript's `JSON.stringify` does not, so send the original
text rather than building it again. Also check the order: address, message, signature.

**`Invalid BIP39 mnemonic (bad word or checksum)`**
A word is wrong, missing or out of order. Extra spaces and capitals are fine.

**`private_key must be 32 bytes…`**
You passed something else, perhaps a seed phrase. Use `PteriSigner.from_mnemonic()` for phrases.

**`payload must be a str`**
Use `json.dumps(data)`.

**`ttl must be more than 0 and at most 300 seconds`**
`ttl` is in seconds: use `60`, not `60000`.

**Everything is `EXPIRED` or `NOT_YET_VALID`**
The clocks of the two computers differ by more than 30 seconds. Turn on automatic time.

---

## Signature format

You need this only to build a compatible implementation.

```text
seed        = BIP39(seed phrase, passphrase)
private_key = SLIP-0010 Ed25519 at m/44'/7337'/account'/0'/index'
address     = "pt" + first 40 hex characters of SHA-256(public_key)
signature   = base64url( public_key[32] + Ed25519( SHA-256(prefix + data) )[64] ), no padding
```

The prefix is `Pteri Signed Message:\n` for messages and `Pteri Signed Envelope:\n` for
envelopes. For envelopes, the data is JSON with no spaces and exactly this key order.
`audience` is left out when not used:

```text
{"v":1,"audience":"…","nonce":"…","timestamp":…,"expiresAt":…,"payload":"…"}
```

Pteri addresses do not match Bitcoin or Litecoin addresses made from the same seed phrase.

## Security

- Signing uses the [`cryptography`](https://cryptography.io) package (OpenSSL), the only dependency. Seed-phrase code is tested against the official BIP39 and SLIP-0010 vectors.
- `PteriSigner` keeps the key out of printed output, attributes and pickles. Python cannot fully hide it from other code in the same process.
- This software has not had an independent security audit.

## License

Apache-2.0
