# pteri_sdk

Sign messages and verify signatures in Flutter and Dart: **iOS, Android, web, Windows,
macOS, Linux** and servers. Pure Dart, with no native code to set up.

- **Sign:** prove that a person, server or AI agent approved an exact piece of text.
- **Verify:** check it anywhere, with no account, database or network request.
- **Envelopes:** signatures that expire in 5 minutes or less and can be limited to one use.
- **Compatible:** sign in your Flutter app and verify on a Node, Python, Java, PHP or .NET server.

**Contents:** [Where do I run this?](#where-do-i-run-this) · [Quick start](#quick-start) ·
[Flutter](#use-it-in-flutter) · [Recipes](#recipes) ·
[Protect an API](#protect-an-api-with-envelopes) · [API reference](#api-reference) ·
[Troubleshooting](#troubleshooting) · [Signature format](#signature-format)

---

## Where do I run this?

This is a **library**: you use it inside your own code. It has no command of its own.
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

You need **Dart 3.5 or newer**. It comes with Flutter 3.24 and newer. Check with `dart --version`.
The commands are the same on Windows, macOS and Linux.

**1. Create a project and add the package**

```sh
dart create pteri_demo
cd pteri_demo
dart pub add pteri_sdk
```

In an existing Flutter app, run only `flutter pub add pteri_sdk`.

**2. Replace the contents of `bin/pteri_demo.dart`**

```dart
import 'package:pteri_sdk/pteri_sdk.dart';

Future<void> main() async {
  // Create a wallet. In a real app, show the phrase to the user once so they can write it down.
  final phrase = await generateMnemonic();
  final signer = await PteriSigner.fromMnemonic(phrase);
  print('address:   ${signer.address}');

  // Sign
  const message = 'I approve invoice #42';
  final signature = await signer.signMessage(message);
  print('signature: $signature');

  // Verify: needs only the address, message and signature
  print(await verifyMessage(signer.address, message, signature)); // true
  print(await verifyMessage(signer.address, 'I approve invoice #43', signature)); // false
}
```

**3. Run it**

```sh
dart run
```

> **Always use `await`.** Every signing and verifying function returns a `Future`.

---

## Use it in Flutter

Add a secure place to keep the phrase: `flutter pub add flutter_secure_storage`. It uses the iOS
Keychain and Android Keystore.

```dart
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:pteri_sdk/pteri_sdk.dart';

const storage = FlutterSecureStorage();

/// Loads the user's wallet, creating it the first time.
Future<PteriSigner> loadSigner() async {
  var phrase = await storage.read(key: 'pteri_phrase');
  if (phrase == null) {
    phrase = await generateMnemonic();
    await storage.write(key: 'pteri_phrase', value: phrase);
    // Now show the phrase to the user once, so they can write it down.
  }
  return PteriSigner.fromMnemonic(phrase);
}
```

- **Call this once** and keep the `PteriSigner`. Do not call it inside `build()`: loading a phrase is deliberately slow.
- **Never keep a phrase** in `shared_preferences`, source code or logs.
- **Without the phrase, a lost phone means a lost wallet.** Make sure the user writes it down.
- **If loading feels slow**, add [`cryptography_flutter`](https://pub.dev/packages/cryptography_flutter), which lets the phone's own crypto do the work.

---

## Recipes

### Several addresses from one seed phrase

```dart
final first = await PteriSigner.fromMnemonic(phrase, index: 0);
final second = await PteriSigner.fromMnemonic(phrase, index: 1);
final extra = await PteriSigner.fromMnemonic(phrase, passphrase: 'my extra secret');
```

These are three unrelated addresses. A wrong passphrase gives a different address, not an error.

### Check a phrase the user typed

```dart
if (!await isValidMnemonic(input)) {
  // Ask the user to check the words and their order.
}
```

### Sign structured data

Sign text, and send that **same text**. Building the JSON again can change it and break the signature.

```dart
final message = jsonEncode({'invoice': 42, 'approved': true});
final signature = await signer.signMessage(message);
// send signer.address, message and signature
```

### Sign a file

```dart
final signature = await signer.signMessage(await File('contract.pdf').readAsBytes());
```

### Verify a signature made in JavaScript

```dart
final ok = await verifyMessage(
  'ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9',
  'I approve invoice #42',
  'aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y8t2DnOsDLaj8uEohKwfmGry4GRpeCZPmcpDK9OcwUluJCvqetPYY2d_jqS8IMR2-yP0RqnnR4TtlcZVuZM3bAI',
); // true
```

---

## Protect an API with envelopes

A plain signature never expires, so someone who copies it can send it again. An
envelope has a short lifetime, can name the service it is for, and has a unique ID (a
*nonce*) so your server can reject repeats.

Your Flutter app signs, and your server verifies. The server can use any Pteri SDK. This complete
example is in Dart on both sides.

**`server.dart`**

```dart
import 'dart:convert';
import 'dart:io';

import 'package:pteri_sdk/pteri_sdk.dart';

// The addresses allowed to call this API. This one is the public test wallet.
const allowed = {'ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9'};
final nonces = MemoryNonceStore(); // create once, not once per request

Future<void> main() async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 3000);
  print('http://localhost:3000');
  await for (final request in server) {
    final body = await utf8.decodeStream(request);
    final result = await verifyEnvelope(
      body,
      audience: 'api.example.com',
      nonceStore: nonces,
    );

    if (!result.valid) {
      request.response.statusCode = 401;
      request.response.write(result.reason!.code);
    } else if (!allowed.contains(result.signer)) {
      // A valid signature says WHO is asking. You decide whether they are ALLOWED.
      request.response.statusCode = 403;
      request.response.write('NOT_ALLOWED');
    } else {
      final action = jsonDecode(result.envelope!.payload);
      print('do: $action');
      request.response.write('OK');
    }
    await request.response.close();
  }
}
```

**`client.dart`**

```dart
import 'dart:convert';
import 'dart:io';

import 'package:pteri_sdk/pteri_sdk.dart';

Future<void> main() async {
  // Public test wallet. Never use it for anything real.
  final signer = await PteriSigner.fromMnemonic('${'abandon ' * 11}about');

  final signed = await signEnvelope(
    signer,
    jsonEncode({'action': 'transfer', 'amount': 5}),
    audience: 'api.example.com', // must match the server
    ttl: const Duration(seconds: 60),
  );

  final client = HttpClient();
  for (var i = 0; i < 2; i++) {
    final request = await client.post('127.0.0.1', 3000, '/do');
    request.headers.contentType = ContentType.json;
    request.write(signed.toJsonString());
    final response = await request.close();
    print('${response.statusCode} ${await utf8.decodeStream(response)}');
  }
  client.close();
}
```

Run the server in one terminal and the client in another. The second, identical request is refused:

```text
200 OK
401 REPLAYED
```

In a Flutter app, send `signed.toJsonString()` as the request body with `http` or `dio`.

### Checklist for your server

- **Check who signed.** Anyone can create a wallet, so "valid" alone does not mean "allowed".
- **Set the audience**, or an envelope made for another service is accepted.
- **Set a nonce store**, or the same envelope works repeatedly until it expires.
- **Read the payload from the result**, not from a separate unsigned copy of the data.

### More than one server

`MemoryNonceStore` remembers only within one process and forgets when it restarts. With several
servers, implement `NonceStore` over something shared, such as Redis:

```dart
class SharedNonceStore implements NonceStore {
  @override
  Future<bool> checkAndSet(String key, int expiresAt, int now) async {
    // Save `key` for (expiresAt - now) milliseconds, only if it does not exist yet.
    // Return true if it was new, false if it was already there.
    // Redis: SET key 1 PX <milliseconds> NX
  }
}
```

The check and the save must be one atomic operation. If the store throws, the envelope is
rejected with `NONCE_STORE_ERROR`.

### Why an envelope was rejected (`result.reason!.code`)

| Reason | Meaning | What to do |
|---|---|---|
| `MALFORMED` | Not a complete signed envelope, or not JSON | Send the complete JSON |
| `UNSUPPORTED_VERSION` | Unknown envelope version | Update the SDK |
| `TTL_TOO_LONG` | Lifetime is above the limit | Use a shorter lifetime |
| `NOT_YET_VALID` | Created in the future | Fix the clock on one of the computers |
| `EXPIRED` | Too old | Sign a new one |
| `AUDIENCE_MISMATCH` | Made for another service | Use the same audience on both sides |
| `ADDRESS_MISMATCH` | Not the signer you required | Check the address option |
| `BAD_SIGNATURE` | Changed after signing | Do not edit the envelope |
| `REPLAYED` | Already used | Sign a new one for each request |
| `NONCE_STORE_ERROR` | The nonce store failed or is full | Check your store |

---

## API reference

Everything is imported from `package:pteri_sdk/pteri_sdk.dart`. Functions return a `Future` unless marked *sync*.

### `PteriSigner`

| Member | Notes |
|---|---|
| `PteriSigner.fromMnemonic(phrase, {passphrase, account, index})` | `ArgumentError` if the phrase is invalid |
| `PteriSigner.fromPrivateKey(key)` | 64 hex characters or 32 bytes |
| `PteriSigner.generate()` | Random and temporary: it cannot be backed up |
| `address`, `publicKey`, `path` *sync* | `path` is null without a seed phrase |
| `signMessage(message)` | `String` or bytes. Returns 128 characters. |

### Messages

| Function | Returns |
|---|---|
| `verifyMessage(address, message, signature)` | `true` or `false`. Never throws. |
| `signMessage(privateKey, message)` | Signature. Prefer `PteriSigner`. |
| `signerAddress(signature)` | Address inside a signature, **not verified**, or null |
| `parseSignature(signature)` *sync* | `ParsedSignature` with `publicKey` and `signature` bytes, or null |

### Envelopes

**`signEnvelope(signer, payload, {ttl, audience})`** returns a `SignedEnvelope`. `ttl` is a
`Duration`: 60 seconds by default, 300 at most. Send its `toJsonString()`, or `toJson()` for a map.

**`verifyEnvelope(signed, {…})`** accepts JSON text, a decoded map or a `SignedEnvelope`, and never throws.

| Option | Default | Meaning |
|---|---|---|
| `audience` | not checked | Require this exact audience |
| `address` | not checked | Require this signer |
| `nonceStore` | none | Accept each envelope only once |
| `clockSkew` | 30 seconds | Allowed clock difference. Also extends acceptance past expiry. |
| `maxTtl` | 300 seconds | Reject lifetimes longer than this |

It returns a `VerifyEnvelopeResult` with `valid`, `envelope`, `signer` and `reason`. When not
valid, `envelope` is null and `signer` is only a claim.

`Envelope` has `payload`, `nonce`, `timestamp`, `expiresAt` (Unix **milliseconds**) and `audience`.
`nonce` and `now` replace the random ID and the clock. Use them only in tests.

### Wallets and seed phrases

| Function | Returns |
|---|---|
| `generateMnemonic({words: 24})` | New phrase of 24 or 12 words |
| `isValidMnemonic(phrase)` | `true` or `false` |
| `walletFromMnemonic(phrase, {passphrase, account, index})` | `MnemonicWallet` with `privateKey`, `publicKey`, `address`, `path` |
| `walletFromPrivateKey(key)`, `generateWallet()` | `Wallet` with `privateKey`, `publicKey`, `address` |
| `addressFromPublicKey(key)` | Address |
| `isAddress(value)` *sync* | Format check only |

Wallets hold the private key as text. Use `PteriSigner` unless you need that.

### Low-level helpers

- **Envelopes** *(sync)*: `createEnvelope`, `canonicalizeEnvelope`, `createNonce`
- **Seed phrases:** `mnemonicToSeed`, `mnemonicToEntropy`, `entropyToMnemonic`, `normalizeMnemonic` *(sync)*
- **Derivation:** `slip10DeriveEd25519`, `derivationPath` *(sync)*, `formatPath` *(sync)*
- **Encoding** *(sync)*: `hexToBytes`, `bytesToHex`, `bytesToBase64url`, `base64urlToBytes`
- **Constants:** `pteriCoinType`, `addressPrefix`, `messagePrefix`, `envelopePrefix`, `signatureBytes`, `envelopeVersion`, `maxEnvelopeTtl`, `defaultEnvelopeTtl`, `defaultClockSkew`
- **Enum:** `EnvelopeError`. Its `code` is the text shown above, such as `EXPIRED`.

---

## Troubleshooting

**`Because … requires SDK version ^3.5.0, version solving failed`**
Update Dart, or run `flutter upgrade`.

**`Target of URI doesn't exist: 'package:pteri_sdk/pteri_sdk.dart'`**
Run `dart pub get` (or `flutter pub get`), then restart your editor.

**The app freezes for a moment when loading the wallet**
Load it once at startup, not in `build()`. See [Use it in Flutter](#use-it-in-flutter).

**`The argument type 'Future<bool>' can't be assigned to 'bool'`**
Add `await` before the function.

**`verifyMessage` returns `false` unexpectedly**
The message must be identical, including spaces, line endings and JSON formatting. Also check the
order: address, message, signature.

**`Invalid BIP39 mnemonic (bad word or checksum)`**
A word is wrong, missing or out of order. Extra spaces and capitals are fine.

**`ttl must be between 1 ms and 300 s`**
Use `Duration(seconds: 60)`. The maximum is 5 minutes.

**Everything is `EXPIRED` or `NOT_YET_VALID`**
The clocks of the phone and server differ by more than 30 seconds. Turn on automatic time.

---

## Signature format

You need this only to build a compatible implementation.

```text
seed       = BIP39(seed phrase, passphrase)
privateKey = SLIP-0010 Ed25519 at m/44'/7337'/account'/0'/index'
address    = "pt" + first 40 hex characters of SHA-256(publicKey)
signature  = base64url( publicKey[32] + Ed25519( SHA-256(prefix + data) )[64] ), no padding
```

The prefix is `Pteri Signed Message:\n` for messages and `Pteri Signed Envelope:\n` for
envelopes. For envelopes, the data is JSON with no spaces and exactly this key order.
`audience` is left out when not used:

```text
{"v":1,"audience":"…","nonce":"…","timestamp":…,"expiresAt":…,"payload":"…"}
```

Pteri addresses do not match Bitcoin or Litecoin addresses made from the same seed phrase.

## Security

- Signing uses the [`cryptography`](https://pub.dev/packages/cryptography) package.
- Dart cannot fully hide a key from other code in the same app.
- This software has not had an independent security audit.

## License

Apache-2.0
