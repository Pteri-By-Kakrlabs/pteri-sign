# Pteri SDK for Java and Kotlin

Sign messages and verify signatures in Java, Kotlin or any JVM language, on **Windows, macOS
and Linux**.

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

You need **Java 11 or newer** and Maven or Gradle. Check with `java -version`.

**1. Add the dependency**

> **Not on Maven Central yet.** Until it is published, download this repository and run
> `mvn install` in `packages/java`. That makes it available on your computer. With Gradle,
> also add `mavenLocal()` to `repositories`.

Maven (`pom.xml`):

```xml
<dependency>
  <groupId>org.pteri</groupId>
  <artifactId>pteri-sdk</artifactId>
  <version>0.1.0</version>
</dependency>
```

Gradle (`build.gradle.kts`):

```kotlin
implementation("org.pteri:pteri-sdk:0.1.0")
```

**2. Create `Demo.java`** in `src/main/java`

```java
import org.pteri.sdk.Pteri;
import org.pteri.sdk.PteriSigner;

public class Demo {
    public static void main(String[] args) {
        // Create a wallet. In a real app, show the phrase to the user once so they can write it down.
        String phrase = Pteri.generateMnemonic();
        PteriSigner signer = PteriSigner.fromMnemonic(phrase);
        System.out.println("address:   " + signer.address());

        // Sign
        String message = "I approve invoice #42";
        String signature = signer.signMessage(message);
        System.out.println("signature: " + signature);

        // Verify: needs only the address, message and signature
        System.out.println(Pteri.verifyMessage(signer.address(), message, signature));                 // true
        System.out.println(Pteri.verifyMessage(signer.address(), "I approve invoice #43", signature)); // false
    }
}
```

**3. Run it** with the Run button in your editor, or with Maven:

```sh
mvn compile org.codehaus.mojo:exec-maven-plugin:3.1.0:java "-Dexec.mainClass=Demo"
```

**In Kotlin**, the calls are the same:

```kotlin
val signer = PteriSigner.fromMnemonic(phrase)
val signature = signer.signMessage("I approve invoice #42")
Pteri.verifyMessage(signer.address(), "I approve invoice #42", signature) // true
```

---

## Recipes

### Load a wallet from an environment variable

```java
PteriSigner signer = PteriSigner.fromMnemonic(System.getenv("PTERI_MNEMONIC"));
```

### Several addresses from one seed phrase

```java
PteriSigner first = PteriSigner.fromMnemonic(phrase);
PteriSigner second = PteriSigner.fromMnemonic(phrase, new WalletOptions().index(1));
PteriSigner extra = PteriSigner.fromMnemonic(phrase, new WalletOptions().passphrase("my extra secret"));
```

These are three unrelated addresses. A wrong passphrase gives a different address, not an error.

### Sign structured data

Turn the object into JSON text with your usual library (Jackson, Gson), sign that text, and send
that **same text**. Building the JSON again can change it and break the signature.

### Sign a file

```java
String signature = signer.signMessage(Files.readAllBytes(Path.of("contract.pdf")));
```

### Verify a signature made in JavaScript

```java
boolean ok = Pteri.verifyMessage(
        "ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9",
        "I approve invoice #42",
        "aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y8t2DnOsDLaj8uEohKwfmGry4GRpeCZPmcpDK9OcwUluJCvqetPYY2d_jqS8IMR2-yP0RqnnR4TtlcZVuZM3bAI"); // true
```

---

## Protect an API with envelopes

A plain signature never expires, so someone who copies it can send it again. An
envelope has a short lifetime, can name the service it is for, and has a unique ID (a
*nonce*) so your server can reject repeats.

This complete example uses only Java's built-in web server.

**`Server.java`**

```java
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.pteri.sdk.*;

public class Server {
    // The addresses allowed to call this API. This one is the public test wallet.
    static final Set<String> ALLOWED = Set.of("ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9");
    static final NonceStore NONCES = new MemoryNonceStore(); // create once, not once per request

    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(3000), 0);
        server.createContext("/do", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            VerifyResult result = Pteri.verifyEnvelope(body,
                    new VerifyOptions().audience("api.example.com").nonceStore(NONCES));

            int status = 200;
            String reply = "OK";
            if (!result.valid()) {
                status = 401;
                reply = result.reason();
            } else if (!ALLOWED.contains(result.signer())) {
                // A valid signature says WHO is asking. You decide whether they are ALLOWED.
                status = 403;
                reply = "NOT_ALLOWED";
            } else {
                System.out.println("do: " + result.envelope().payload());
            }
            byte[] out = reply.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        System.out.println("http://localhost:3000");
    }
}
```

**`Client.java`**

```java
import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import org.pteri.sdk.*;

public class Client {
    public static void main(String[] args) throws Exception {
        // Public test wallet. Never use it for anything real.
        PteriSigner signer = PteriSigner.fromMnemonic("abandon ".repeat(11) + "about");

        SignedEnvelope signed = Pteri.signEnvelope(signer, "{\"action\":\"transfer\",\"amount\":5}",
                new SignOptions()
                        .audience("api.example.com") // must match the server
                        .ttl(Duration.ofSeconds(60)));

        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:3000/do"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(signed.toJson()))
                .build();
        for (int i = 0; i < 2; i++) {
            HttpResponse<String> r = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
            System.out.println(r.statusCode() + " " + r.body());
        }
    }
}
```

Run `Server`, then `Client`. The second, identical request is refused:

```text
200 OK
401 REPLAYED
```

**In Spring Boot**, take the body as text with `@RequestBody String body` and pass it to
`Pteri.verifyEnvelope`. Make the `NonceStore` a `@Bean` so that there is only one.

### Checklist for your server

- **Check who signed.** Anyone can create a wallet, so "valid" alone does not mean "allowed".
- **Set the audience**, or an envelope made for another service is accepted.
- **Set a nonce store**, or the same envelope works repeatedly until it expires.
- **Read the payload from the result**, not from a separate unsigned copy of the data.

### More than one server

`MemoryNonceStore` remembers only within one process and forgets when it restarts. With several
servers, share the memory. Example with Jedis:

```java
NonceStore store = (key, expiresAt, now) ->
        "OK".equals(jedis.set("pteri:" + key, "1", SetParams.setParams().nx().px(Math.max(1, expiresAt - now))));
```

The check and the save must be one atomic operation. If the store throws, the envelope is
rejected with `NONCE_STORE_ERROR`.

### Why an envelope was rejected (`result.reason()`)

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

Everything is in the package `org.pteri.sdk`.

### `PteriSigner`

| Member | Notes |
|---|---|
| `fromMnemonic(phrase)`, `fromMnemonic(phrase, options)` | `IllegalArgumentException` if the phrase is invalid |
| `fromPrivateKey(hex)` | 64 hex characters |
| `generate()` | Random and temporary: it cannot be backed up |
| `address()`, `publicKey()`, `path()` | `path()` is null without a seed phrase |
| `signMessage(String)`, `signMessage(byte[])` | Returns 128 characters |

`WalletOptions` has `passphrase("")`, `account(0)` and `index(0)`.

### `Pteri`

| Method | Returns |
|---|---|
| `verifyMessage(address, message, signature)` | `true` or `false`. Bad input is `false`. `message` is `String` or `byte[]`. |
| `signEnvelope(signer, payload)`, `signEnvelope(signer, payload, options)` | `SignedEnvelope`. Send its `toJson()`. |
| `verifyEnvelope(json, options)` | `VerifyResult`. A bad envelope never throws. |
| `signerAddress(signature)` | Address inside a signature, **not verified**, or `null` |
| `generateMnemonic()`, `generateMnemonic(12)`, `isValidMnemonic(phrase)` | New phrase; check a phrase |
| `walletFromMnemonic(phrase, options)`, `walletFromPrivateKey(hex)`, `generateWallet()` | `Wallet` with `privateKey()`, `publicKey()`, `address()`, `path()`. Prefer `PteriSigner`. |
| `addressFromPublicKey(hex)`, `isAddress(text)` | Address; format check only |

**`SignOptions`:** `ttl(Duration)`, default 60 seconds and maximum 300; `audience(String)`.

**`VerifyOptions`**

| Option | Default | Meaning |
|---|---|---|
| `audience(String)` | not checked | Require this exact audience |
| `address(String)` | not checked | Require this signer |
| `nonceStore(NonceStore)` | none | Accept each envelope only once |
| `clockSkew(Duration)` | 30 seconds | Allowed clock difference. Also extends acceptance past expiry. |
| `maxTtl(Duration)` | 300 seconds | Reject lifetimes longer than this |

`nonce(…)` and `nowMs(…)` replace the random ID and the clock. Use them only in tests.

**`VerifyResult`** has `valid()`, `envelope()`, `signer()` and `reason()`. When not valid,
`envelope()` is null and `signer()` is only a claim.

**`Envelope`** has `payload()`, `nonce()`, `timestamp()`, `expiresAt()` (Unix **milliseconds**) and `audience()`.

---

## Troubleshooting

**`Could not find artifact org.pteri:pteri-sdk`**
It is not on Maven Central yet. Follow the note in the [Quick start](#quick-start).

**`invalid target release` or `release version 11 not supported`**
Your build uses an older Java. Install Java 11 or newer and check `JAVA_HOME`.

**`NullPointerException` from `fromMnemonic`**
The phrase is null, usually because the environment variable is not set in this terminal or editor.

**`verifyMessage` returns `false` unexpectedly**
The message must be identical, including spaces, line endings and JSON formatting. Also check the
order: address, message, signature.

**`Invalid BIP39 mnemonic (bad word or checksum)`**
A word is wrong, missing or out of order. Extra spaces and capitals are fine.

**`ttl must be more than 0 and at most 300 seconds`**
Use `Duration.ofSeconds(60)`.

**Everything is `EXPIRED` or `NOT_YET_VALID`**
The clocks of the two computers differ by more than 30 seconds. Turn on automatic time.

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

- Signing uses [BouncyCastle](https://www.bouncycastle.org), the only dependency.
- Keys are left out of `toString()`. Java cannot fully hide them from other code in the same process.
- This software has not had an independent security audit.
- Android has not been tested yet.

## License

Apache-2.0
