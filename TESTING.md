# Testing

You can test everything in this repository with **one tool: Docker**. You do not need Node,
Python, Java, PHP, Dart or .NET on your computer. The commands are the same on **Windows,
macOS and Linux**.

**Contents:** [Test with Docker](#test-with-docker) · [Try it by hand](#try-it-by-hand) ·
[Test without Docker](#test-without-docker) · [What is tested](#what-is-tested) ·
[Troubleshooting](#troubleshooting)

---

## Test with Docker

**1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/)** and open it.
Wait until it says it is running.

**2. Get the code** and open a terminal in its folder:

```sh
git clone https://github.com/Pteri-By-Kakrlabs/pteri-sign.git
cd pteri-sign
```

**3. Run one of these:**

| To test | Command | Success looks like |
|---|---|---|
| JavaScript SDK, CLI and MCP server | `docker compose -f compose.test.yaml run --rm javascript` | `fail 0` for each package |
| Python SDK | `docker compose -f compose.test.yaml run --rm python` | `111 passed` |
| Java SDK | `docker compose -f compose.test.yaml run --rm java` | `BUILD SUCCESS` |
| PHP SDK | `docker compose -f compose.test.yaml run --rm php` | `OK (15 tests, …)` |
| Dart SDK | `docker compose -f compose.test.yaml run --rm dart` | `All tests passed!`, then `200 OK` and `401 REPLAYED` |
| .NET SDK | `docker compose -f compose.test.yaml run --rm dotnet` | `Passed!` |

**Everything at once:**

```sh
docker compose -f compose.test.yaml up
```

Each line starts with the name of its test. When all have finished, every one should say
`exited with code 0`. Then clean up:

```sh
docker compose -f compose.test.yaml down
```

The first run is slow because Docker downloads each language. Your files are mounted
read-only and copied into the container, so testing never changes them.

---

## Try it by hand

Create a wallet with the published command-line tool, without installing it:

```sh
docker run --rm node:22 npx -y @pteri/cli new
```

Check a real signature. It prints `VALID`. Change `42` to `43` and it prints `INVALID`:

```sh
docker run --rm node:22 npx -y @pteri/cli verify ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9 "I approve invoice #42" aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y8t2DnOsDLaj8uEohKwfmGry4GRpeCZPmcpDK9OcwUluJCvqetPYY2d_jqS8IMR2-yP0RqnnR4TtlcZVuZM3bAI
```

Each guide has a quick start to copy: [JavaScript](packages/sdk/README.md#quick-start) ·
[Python](packages/python/README.md#quick-start) · [Java and Kotlin](packages/java/README.md#quick-start) ·
[PHP](packages/php/README.md#quick-start) · [Dart and Flutter](packages/dart/README.md#quick-start) ·
[.NET](packages/dotnet/README.md#quick-start) · [Command line](packages/cli/README.md) ·
[AI assistants](packages/mcp/README.md)

---

## Test without Docker

Run these from the repository folder. Each needs its own language installed.

| Part | You need | Commands |
|---|---|---|
| SDK, CLI, MCP | Node 22+ | `npm install`, `npm run build:packages`, `npm run test:packages` |
| HTTP API | Node 22+ | `npm install`, `npm test`, `npm run test:e2e` |
| Python | Python 3.10+, [uv](https://docs.astral.sh/uv/) | `cd packages/python`, `uv run pytest` |
| Java | Java 11+, Maven | `cd packages/java`, `mvn test` |
| PHP | PHP 8.1+, Composer | `cd packages/php`, `composer install`, `composer test` |
| Dart | Dart 3.5+ | `cd packages/dart`, `dart pub get`, `dart test` |
| .NET | .NET 8 SDK | `dotnet test packages/dotnet/Pteri.Sdk.sln` |

---

## What is tested

Every SDK must reproduce the same shared files exactly, so a signature made in one language
always verifies in another:

- [`vectors.json`](packages/sdk/test/vectors.json): wallets, addresses and message signatures
- [`envelope-vectors.json`](packages/sdk/test/envelope-vectors.json): envelopes

They also test the official BIP39 and SLIP-0010 vectors, changed messages and signatures, expiry,
repeated envelopes, malformed input and failing nonce stores.

**Docker tests Linux only.** GitHub Actions also runs the JavaScript, Python and .NET tests on
Windows and macOS.

---

## Troubleshooting

**`Cannot connect to the Docker daemon` or `error during connect`**
Docker Desktop is not running. Open it and wait until it is ready.

**`no configuration file provided` or `compose.test.yaml: no such file`**
You are in the wrong folder. Run `cd pteri-sign` first.

**`docker: 'compose' is not a docker command`**
Your Docker is old. Update Docker Desktop.

**`Mounts denied` or an empty `/src` folder** (macOS, Linux)
Allow the folder in Docker Desktop → Settings → Resources → File sharing.

**A download fails or times out**
Run the same command again. On a company network, Docker may need your proxy settings.

**A test fails**
Please [open an issue](https://github.com/Pteri-By-Kakrlabs/pteri-sign/issues) with the
command and its full output.
