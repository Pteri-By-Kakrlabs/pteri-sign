# @pteri/cli

`pteri`: a local wallet for Pteri message signing. Nothing leaves your machine.

```bash
npm install -g @pteri/cli
```

The seed phrase and optional BIP39 passphrase are read from environment
variables so they stay out of shell history.

```bash
pteri new                       # new 24-word wallet (or: pteri new 12)

export PTERI_MNEMONIC="word1 word2 …"
export PTERI_PASSPHRASE="optional 25th word"

pteri restore [index]                                 # show address
pteri sign "I approve invoice #42" [index]            # address + signature
pteri verify <address> "I approve invoice #42" <sig>  # exit 0 = VALID, 1 = INVALID

# Replay-protected envelope (max 300 s)
pteri envelope '{"action":"deploy"}' --ttl 60 --aud ci.example.com > signed.json
pteri verify-envelope - --aud ci.example.com < signed.json

unset PTERI_MNEMONIC
```

PowerShell: `$env:PTERI_MNEMONIC = "…"` and `Remove-Item Env:PTERI_MNEMONIC`.

> Write the seed phrase down offline. Anyone with it controls the wallet. A
> forgotten passphrase cannot be recovered and gives a different, empty wallet.

Built on [@pteri/sdk](../sdk). License: Apache-2.0.
