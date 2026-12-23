# Pteri.Sdk

Local-first message signing for .NET: Ed25519 signatures, BIP39 seed-phrase
wallets, and replay-protected envelopes. Targets .NET Standard 2.0 and .NET 8,
so it runs on ASP.NET Core, MAUI, Xamarin, Unity, .NET Framework 4.6.2+ and
Native AOT. The only dependency is BouncyCastle (fully managed).

Byte-compatible with [`@pteri/sdk`](https://www.npmjs.com/package/@pteri/sdk) (JavaScript) and
`pteri_sdk` (Flutter): a signature made in a Flutter or browser app
verifies in your .NET backend, and vice versa.

```bash
dotnet add package Pteri.Sdk
```

## Quick start

```csharp
using Pteri.Sdk;

var phrase = PteriCrypto.GenerateMnemonic();            // 24 words; show once, store offline
using var signer = PteriSigner.FromMnemonic(phrase);

var signature = signer.SignMessage("I approve invoice #42");

// Anywhere, with no key and no network:
PteriCrypto.VerifyMessage(signer.Address, "I approve invoice #42", signature); // true
```

## Verifying envelopes in ASP.NET Core

Clients (JS, Flutter, .NET, the `pteri` CLI or the MCP server) sign actions as
envelopes so captured requests can't be replayed. Verify them like this:

```csharp
using Pteri.Sdk;

builder.Services.AddSingleton<INonceStore>(new MemoryNonceStore()); // use a shared store for multiple instances

app.MapPost("/do", async (HttpRequest req, INonceStore nonces) =>
{
    using var reader = new StreamReader(req.Body);
    var result = await PteriEnvelope.VerifyJsonAsync(await reader.ReadToEndAsync(), new VerifyEnvelopeOptions
    {
        Audience = "api.example.com",
        NonceStore = nonces,
    });
    if (!result.Valid) return Results.Unauthorized(); // result.ReasonCode: EXPIRED, REPLAYED, ...
    var action = JsonDocument.Parse(result.Envelope!.Payload);
    // result.Signer is the verified "pt…" address
    return Results.Ok();
});
```

Signing one:

```csharp
var signed = PteriEnvelope.Sign(signer, JsonSerializer.Serialize(new { action = "transfer", amount = 5 }),
    new CreateEnvelopeOptions { Ttl = TimeSpan.FromSeconds(60), Audience = "api.example.com" });
await http.PostAsync(url, new StringContent(signed.ToJson(), Encoding.UTF8, "application/json"));
```

### Redis nonce store

```csharp
public sealed class RedisNonceStore(IDatabase db) : INonceStore
{
    public Task<bool> CheckAndSetAsync(string key, long expiresAt, long now, CancellationToken ct = default) =>
        db.StringSetAsync("pteri:nonce:" + key, 1, TimeSpan.FromMilliseconds(Math.Max(1, expiresAt - now)), When.NotExists);
}
```

If the store throws, verification fails closed with `NonceStoreError`.

## API

| Member | Notes |
|---|---|
| `PteriCrypto.GenerateMnemonic(24)`, `IsValidMnemonic` | BIP39 English |
| `PteriCrypto.WalletFromMnemonic(phrase, new DerivationOptions { Passphrase, Account, Index })` | `MnemonicWallet` with `PrivateKey`, `PublicKey`, `Address`, `Path` |
| `PteriCrypto.GenerateWallet()`, `WalletFromPrivateKey(hex or byte[])` | Raw-key wallets |
| `PteriSigner.FromMnemonic / FromPrivateKey / Generate` | Holds the key, `IDisposable`. `Address`, `PublicKey`, `Path`, `SignMessage()` |
| `PteriCrypto.SignMessage(key, message)` | String or `byte[]` message |
| `PteriCrypto.VerifyMessage(address, message, signature)` | `bool`, never throws |
| `PteriCrypto.SignerAddress(signature)` | Embedded address, **unverified** |
| `PteriEnvelope.Sign(signer, payload, options)` | `SignedEnvelope` with `ToJson()`, `SignedEnvelope.TryParse(json)` |
| `PteriEnvelope.VerifyJsonAsync(json, options)` / `VerifyAsync(signed, options)` | `VerifyEnvelopeResult` with `Valid`, `Envelope`, `Signer`, `Reason`, `ReasonCode` |
| `MemoryNonceStore`, `INonceStore` | Thread-safe in-memory store; implement the interface for Redis etc. |
| `Bip39`, `Slip10`, `PteriEncoding` | Lower-level building blocks |

## Notes

- Non-ASCII passphrases are normalized with `string.Normalize(FormKD)`, which
  needs ICU. If your app runs with `InvariantGlobalization`, keep passphrases ASCII.
- An envelope containing invalid Unicode (an unpaired surrogate) is rejected as
  `MALFORMED`, because `System.Text.Json` cannot represent it. Ordinary text and emoji are fine.
- Prefer `PteriSigner` over passing private-key strings, and dispose it when done.

## Format

Same as every Pteri implementation. See [docs/SPEC.md](https://github.com/Pteri-By-Kakrlabs/pteri-sign/blob/main/docs/SPEC.md).

## License

Apache-2.0
