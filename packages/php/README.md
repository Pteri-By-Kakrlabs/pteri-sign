# pteri/sdk for PHP

Sign messages and verify signatures in PHP: plain PHP, Laravel, Symfony or WordPress, on
**Windows, macOS and Linux**.

- **Sign:** prove that a person, server or AI agent approved an exact piece of text.
- **Verify:** check it anywhere, with no account, database or network request.
- **Envelopes:** signatures that expire in 5 minutes or less and can be limited to one use.
- **Compatible:** sign in any Pteri SDK (JavaScript, Python, Java, PHP, Dart, .NET) and verify in any other.

**Contents:** [Where do I run this?](#where-do-i-run-this) · [Quick start](#quick-start) ·
[Recipes](#recipes) · [Protect an API](#protect-an-api-with-envelopes) ·
[API reference](#api-reference) · [Troubleshooting](#troubleshooting) ·
[Signature format](#signature-format)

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

You need **PHP 8.1 or newer** (64-bit) and [Composer](https://getcomposer.org/download/).
Check with `php --version`. The commands are the same on Windows, macOS and Linux.

**1. Turn on the sodium extension if needed.** Run `php -m` and look for `sodium` in the list.
If it is missing, see [Troubleshooting](#troubleshooting).

**2. Create a project**

> **Not on Packagist yet.** Until it is published, download this repository and tell
> Composer where it is before the `composer require` line:
> `composer config repositories.pteri path /path/to/pteri-sign/packages/php`,
> then use `composer require pteri/sdk:@dev`.

```sh
mkdir pteri-demo
cd pteri-demo
composer require pteri/sdk
```

**3. Create a file called `demo.php`**

```php
<?php
require 'vendor/autoload.php';

use Pteri\Pteri;
use Pteri\PteriSigner;

// Create a wallet. In a real app, show the phrase to the user once so they can write it down.
$phrase = Pteri::generateMnemonic();
$signer = PteriSigner::fromMnemonic($phrase);
echo "address:   $signer->address\n";

// Sign
$message = 'I approve invoice #42';
$signature = $signer->signMessage($message);
echo "signature: $signature\n";

// Verify: needs only the address, message and signature
var_dump(Pteri::verifyMessage($signer->address, $message, $signature));                // true
var_dump(Pteri::verifyMessage($signer->address, 'I approve invoice #43', $signature)); // false
```

**4. Run it**

```sh
php demo.php
```

---

## Recipes

### Load a wallet from an environment variable

```php
$signer = PteriSigner::fromMnemonic(getenv('PTERI_MNEMONIC') ?: throw new RuntimeException('Set PTERI_MNEMONIC'));
```

In Laravel, put the phrase in `.env`, read it in a config file with `env()`, and use `config()` in your code.

### Several addresses from one seed phrase

```php
$first = PteriSigner::fromMnemonic($phrase, index: 0);
$second = PteriSigner::fromMnemonic($phrase, index: 1);
$extra = PteriSigner::fromMnemonic($phrase, passphrase: 'my extra secret');
```

These are three unrelated addresses. A wrong passphrase gives a different address, not an error.

### Sign structured data

Sign text, and send that **same text**. Building the JSON again can change it and break the signature.

```php
$message = json_encode(['invoice' => 42, 'approved' => true]);
$signature = $signer->signMessage($message);
// send $signer->address, $message and $signature
```

### Sign a file

```php
$signature = $signer->signMessage(file_get_contents('contract.pdf'));
```

### Verify a signature made in JavaScript

```php
$ok = Pteri::verifyMessage(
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

> **PHP forgets everything after each request**, so the used IDs must be stored outside PHP.
> `PdoNonceStore` keeps them in your database. Do not use `MemoryNonceStore` on a website: it
> would accept repeats.

This is a complete example using SQLite. Save both files next to `vendor`.

**`server.php`**

```php
<?php
require 'vendor/autoload.php';

use Pteri\PdoNonceStore;
use Pteri\Pteri;

// The addresses allowed to call this API. This one is the public test wallet.
const ALLOWED = ['ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9'];

// Use your own database here: MySQL, MariaDB, PostgreSQL or SQLite.
$nonceStore = new PdoNonceStore(new PDO('sqlite:' . __DIR__ . '/nonces.db'));
$nonceStore->createTable(); // in a real app, do this once in a migration

header('Content-Type: application/json');
$result = Pteri::verifyEnvelope(file_get_contents('php://input'), audience: 'api.example.com', nonceStore: $nonceStore);

if (!$result->valid) {
    http_response_code(401);
    exit(json_encode(['error' => $result->reason]));
}
// A valid signature says WHO is asking. You decide whether they are ALLOWED.
if (!in_array($result->signer, ALLOWED, true)) {
    http_response_code(403);
    exit(json_encode(['error' => 'NOT_ALLOWED']));
}
echo json_encode(['ok' => true, 'action' => json_decode($result->envelope->payload)]);
```

**`client.php`**

```php
<?php
require 'vendor/autoload.php';

use Pteri\Pteri;
use Pteri\PteriSigner;

// Public test wallet. Never use it for anything real.
$signer = PteriSigner::fromMnemonic(str_repeat('abandon ', 11) . 'about');

$signed = Pteri::signEnvelope(
    $signer,
    json_encode(['action' => 'transfer', 'amount' => 5]),
    ttl: 60,                      // seconds
    audience: 'api.example.com',  // must match the server
);

for ($i = 0; $i < 2; $i++) {
    echo file_get_contents('http://localhost:3000', false, stream_context_create(['http' => [
        'method' => 'POST',
        'header' => 'Content-Type: application/json',
        'content' => $signed->toJson(),
        'ignore_errors' => true,
    ]])), "\n";
}
```

Run `php -S localhost:3000 server.php` in one terminal and `php client.php` in another. The
second, identical request is refused:

```text
{"ok":true,"action":{"action":"transfer","amount":5}}
{"error":"REPLAYED"}
```

### Laravel and Redis

Implement `NonceStore` over anything shared that can "save only if new" in one step.

```php
use Illuminate\Support\Facades\Cache;
use Pteri\NonceStore;

// Needs a shared cache driver such as redis, memcached or database, not "array".
final class LaravelNonceStore implements NonceStore
{
    public function checkAndSet(string $key, int $expiresAt, int $now): bool
    {
        return Cache::add("pteri:$key", 1, (int) ceil(max(1, $expiresAt - $now) / 1000));
    }
}
```

```php
// With the phpredis extension
final class RedisNonceStore implements Pteri\NonceStore
{
    public function __construct(private Redis $redis)
    {
    }

    public function checkAndSet(string $key, int $expiresAt, int $now): bool
    {
        return $this->redis->set("pteri:$key", 1, ['nx', 'px' => max(1, $expiresAt - $now)]) === true;
    }
}
```

In a Laravel controller, pass `$request->getContent()` to `Pteri::verifyEnvelope()`.

### Checklist for your server

- **Check who signed.** Anyone can create a wallet, so "valid" alone does not mean "allowed".
- **Set the audience**, or an envelope made for another service is accepted.
- **Set a nonce store**, or the same envelope works repeatedly until it expires.
- **Read the payload from the result**, not from a separate unsigned copy of the data.

### Why an envelope was rejected (`$result->reason`)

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

### `Pteri\PteriSigner`

| Member | Notes |
|---|---|
| `fromMnemonic($phrase, passphrase: '', account: 0, index: 0)` | `InvalidArgumentException` if the phrase is invalid |
| `fromPrivateKey($hex)` | 64 hex characters |
| `generate()` | Random and temporary: it cannot be backed up |
| `->address`, `->publicKey`, `->path` | `path` is null without a seed phrase |
| `->signMessage($message)` | Text or raw bytes. Returns 128 characters. |

### `Pteri\Pteri`

| Function | Returns |
|---|---|
| `verifyMessage($address, $message, $signature)` | `true` or `false`. Bad input is `false`. |
| `signEnvelope($signer, $payload, ttl: 60, audience: null)` | `SignedEnvelope`. `ttl` is in seconds, up to 300. |
| `verifyEnvelope($signed, …)` | `VerifyResult`. Accepts JSON text, decoded JSON or a `SignedEnvelope`. |
| `signerAddress($signature)` | Address inside a signature, **not verified**, or `null` |
| `generateMnemonic(24)`, `isValidMnemonic($phrase)` | New phrase of 24 or 12 words; check a phrase |
| `walletFromMnemonic(…)`, `walletFromPrivateKey($hex)`, `generateWallet()` | `Wallet` with `privateKey`, `publicKey`, `address`, `path`. Prefer `PteriSigner`. |
| `signMessage($privateKey, $message)` | Signature. Prefer `PteriSigner`. |
| `addressFromPublicKey($hex)`, `isAddress($value)` | Address; format check only |

**Options for `verifyEnvelope`**

| Option | Default | Meaning |
|---|---|---|
| `audience` | not checked | Require this exact audience |
| `address` | not checked | Require this signer |
| `nonceStore` | none | Accept each envelope only once |
| `clockSkew` | `30` | Allowed clock difference in seconds. Also extends acceptance past expiry. |
| `maxTtl` | `300` | Reject lifetimes longer than this, in seconds |

**`VerifyResult`** has `valid`, `envelope`, `signer` and `reason`. Always test `->valid`: a PHP
object is truthy even when the envelope is bad. When not valid, `signer` is only a claim.

**`Envelope`** has `payload`, `nonce`, `timestamp`, `expiresAt` (Unix **milliseconds**) and `audience`.

**Nonce stores:** `PdoNonceStore($pdo, 'pteri_nonces')`, `MemoryNonceStore` (tests and
single-process workers only), or your own `NonceStore`.

---

## Troubleshooting

**`Call to undefined function sodium_crypto_…` or Composer says `ext-sodium` is missing**
Run `php --ini` to find `php.ini`, remove the `;` before `extension=sodium`, and restart your
web server. On Linux, it may be a separate package such as `php-sodium`.

**`could not find driver`**
Turn on the PDO driver for your database in `php.ini`, for example `extension=pdo_sqlite` or `extension=pdo_mysql`.

**Everything is `NONCE_STORE_ERROR`**
The table does not exist or the database is unreachable. Call `createTable()` once. With
PostgreSQL, do not verify inside a transaction that is already open.

**`verifyMessage` returns `false` unexpectedly**
The message must be identical, including spaces and line endings. `json_encode` writes `\/` and
`\u00e9` where other languages may not, so use the original text rather than building it again.

**`payload must be valid UTF-8`**
Convert the text to UTF-8, or use `base64_encode()` for binary data.

**`ttl must be more than 0 and at most 300 seconds`**
`ttl` is in seconds: use `60`, not `60000`.

**`Invalid BIP39 mnemonic (bad word or checksum)`**
A word is wrong, missing or out of order. Extra spaces and capitals are fine.

**An envelope from another language is `MALFORMED`**
PHP cannot represent invalid Unicode (half of an emoji pair). Ordinary text and emoji are fine.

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

- Signing uses PHP's own sodium extension.
- `PteriSigner` hides the key from `var_dump()`, JSON and serialization.
- This software has not had an independent security audit.

## License

Apache-2.0
