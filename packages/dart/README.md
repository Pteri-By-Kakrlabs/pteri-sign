# pteri_sdk

Local-first message signing for Flutter and Dart: Ed25519 signatures, BIP39
seed-phrase wallets, and replay-protected envelopes. Pure Dart, so it runs on
iOS, Android, web, macOS, Windows, Linux and the Dart VM.

Byte-compatible with [`@pteri/sdk`](../sdk) (JavaScript) and
[`Pteri.Sdk`](../dotnet) (.NET): a signature made in a Flutter app verifies on
a Node, .NET or any other Pteri backend, and vice versa.

```yaml
dependencies:
  pteri_sdk: ^0.1.0
```

## Quick start

```dart
import 'package:pteri_sdk/pteri_sdk.dart';

final phrase = await generateMnemonic();               // 24 words; show once, store offline
final signer = await PteriSigner.fromMnemonic(phrase);

final signature = await signer.signMessage('I approve invoice #42');

// Anywhere, with no key and no network:
await verifyMessage(signer.address, 'I approve invoice #42', signature); // true
```

## Replay-protected envelopes

For actions (an app calling your API, approving a payment), sign an envelope so
a captured signature can't be replayed later or against another service:

```dart
import 'dart:convert';
import 'package:http/http.dart' as http;

final signed = await signEnvelope(
  signer,
  jsonEncode({'action': 'transfer', 'amount': 5}),
  ttl: const Duration(seconds: 60), // max 300 s
  audience: 'api.example.com',
);
await http.post(Uri.parse('https://api.example.com/do'), body: signed.toJsonString());
```

Verify on any Pteri backend, or in Dart:

```dart
final nonces = MemoryNonceStore();
final r = await verifyEnvelope(requestBody, audience: 'api.example.com', nonceStore: nonces);
if (!r.valid) throw Exception(r.reason!.code); // e.g. EXPIRED, REPLAYED
final action = jsonDecode(r.envelope!.payload);
```

`verifyEnvelope` accepts a `SignedEnvelope`, a decoded JSON map or JSON text,
and never throws.

## API

All crypto functions return `Future`s.

| Function | Notes |
|---|---|
| `generateMnemonic({words: 24})`, `isValidMnemonic(phrase)` | BIP39 English |
| `walletFromMnemonic(phrase, {passphrase, account, index})` | `MnemonicWallet` with `privateKey`, `publicKey`, `address`, `path` |
| `generateWallet()`, `walletFromPrivateKey(hexOrBytes)` | Raw-key wallets |
| `PteriSigner.fromMnemonic / fromPrivateKey / generate` | Holds the key; exposes `address`, `publicKey`, `path`, `signMessage()` |
| `signMessage(privateKey, message)` | `message` is a `String` or `List<int>` |
| `verifyMessage(address, message, signature)` | `bool`, never throws |
| `signerAddress(signature)` | Embedded address, **unverified** |
| `signEnvelope(signerOrKey, payload, {ttl, audience})` | `SignedEnvelope` (`toJson`, `toJsonString`, `SignedEnvelope.parse`) |
| `verifyEnvelope(input, {now, maxTtl, clockSkew, audience, address, nonceStore})` | `VerifyEnvelopeResult` with `valid`, `envelope`, `signer`, `reason` |
| `MemoryNonceStore({maxEntries})`, `NonceStore` | Implement `checkAndSet` over Redis, a database, etc. |

## Flutter tips

- **Faster key derivation:** add [`cryptography_flutter`](https://pub.dev/packages/cryptography_flutter)
  and call `FlutterCryptography.enable()` at startup to use the platform's native
  crypto. Seed-phrase derivation runs 2048 rounds of PBKDF2, which is noticeably
  quicker natively.
- **Store keys securely:** keep the seed phrase or private key in the platform
  keystore (for example with `flutter_secure_storage`), never in shared
  preferences or source code. Keep a `PteriSigner` in memory, not raw keys.

## Format

Same as every Pteri implementation. See [docs/SPEC.md](../../docs/SPEC.md).
Pteri wallets are not Bitcoin or Litecoin wallets.

## License

Apache-2.0
