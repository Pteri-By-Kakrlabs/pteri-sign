<?php

declare(strict_types=1);

namespace Pteri\Tests;

use PHPUnit\Framework\TestCase;
use Pteri\Bip39;
use Pteri\MemoryNonceStore;
use Pteri\NonceStore;
use Pteri\PdoNonceStore;
use Pteri\Pteri;
use Pteri\PteriSigner;
use Pteri\SignedEnvelope;

final class PteriTest extends TestCase
{
    private const T0 = 1_765_000_000_000;
    private const PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

    /** @return array<string, mixed> Vectors shared with every other Pteri SDK. */
    private static function vectors(string $name): array
    {
        return json_decode((string) file_get_contents(__DIR__ . "/../../sdk/test/$name"), true, 512, JSON_THROW_ON_ERROR);
    }

    /** @param array<string, mixed> $options */
    private static function reason(mixed $signed, array $options = []): string
    {
        return Pteri::verifyEnvelope($signed, ...($options + ['nowMs' => self::T0]))->reason ?? 'OK';
    }

    /** @param array<string, mixed> $options */
    private static function make(string $payload = 'x', array $options = [], ?PteriSigner $signer = null): SignedEnvelope
    {
        return Pteri::signEnvelope($signer ?? PteriSigner::generate(), $payload, ...($options + ['nowMs' => self::T0]));
    }

    /**
     * @param array<string, mixed> $changes
     * @return array<string, mixed>
     */
    private static function edited(SignedEnvelope $signed, array $changes): array
    {
        $wire = json_decode($signed->toJson(), true);
        $wire['envelope'] = $changes + $wire['envelope'];

        return $wire;
    }

    public function testSharedWalletVectors(): void
    {
        $vectors = self::vectors('vectors.json');
        self::assertSame($vectors['messagePrefix'], Pteri::MESSAGE_PREFIX);
        self::assertSame($vectors['coinType'], Pteri::COIN_TYPE);
        foreach ($vectors['mnemonicWallets'] as $v) {
            $args = [$v['mnemonic'], $v['passphrase'], $v['account'], $v['index']];
            $wallet = Pteri::walletFromMnemonic(...$args);
            $signer = PteriSigner::fromMnemonic(...$args);
            self::assertSame(
                [$v['privateKey'], $v['publicKey'], $v['address'], $v['path']],
                [$wallet->privateKey, $wallet->publicKey, $wallet->address, $wallet->path],
            );
            foreach ($v['signatures'] as $s) {
                self::assertSame($s['signature'], $signer->signMessage($s['message']));
                self::assertTrue(Pteri::verifyMessage($v['address'], $s['message'], $s['signature']));
            }
        }
        foreach ($vectors['privateKeyWallets'] as $v) {
            $wallet = Pteri::walletFromPrivateKey($v['privateKey']);
            self::assertSame([$v['publicKey'], $v['address']], [$wallet->publicKey, $wallet->address]);
            foreach ($v['signatures'] as $s) {
                self::assertSame($s['signature'], Pteri::signMessage($v['privateKey'], $s['message']));
            }
        }
    }

    public function testSharedEnvelopeVectors(): void
    {
        $vectors = self::vectors('envelope-vectors.json');
        self::assertSame($vectors['envelopePrefix'], Pteri::ENVELOPE_PREFIX);
        foreach ($vectors['cases'] as $v) {
            $e = $v['signed']['envelope'];
            $signed = Pteri::signEnvelope(
                PteriSigner::fromPrivateKey($v['privateKey']),
                $e['payload'],
                ttl: ($e['expiresAt'] - $e['timestamp']) / 1000,
                audience: $e['audience'] ?? null,
                nonce: $e['nonce'],
                nowMs: $e['timestamp'],
            );
            self::assertSame($v['canonical'], $signed->envelope->canonicalize());
            self::assertEquals($v['signed'], json_decode($signed->toJson(), true));
            foreach ([$signed, $signed->toJson(), $v['signed'], json_decode($signed->toJson())] as $wire) {
                self::assertSame('OK', self::reason($wire, ['nowMs' => $v['verifyAt'], 'audience' => $e['audience'] ?? null]));
            }
        }
    }

    public function testOfficialBip39Vectors(): void
    {
        $cases = [
            [str_repeat('00', 16), self::PHRASE, 'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04'],
            [str_repeat('ff', 32), str_repeat('zoo ', 23) . 'vote', 'dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad'],
            ['9e885d952ad362caeb4efe34a8e91bd2', 'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic', '274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028'],
        ];
        foreach ($cases as [$entropy, $mnemonic, $seed]) {
            self::assertSame($mnemonic, Bip39::fromEntropy((string) hex2bin($entropy)));
            self::assertSame($entropy, bin2hex((string) Bip39::toEntropy($mnemonic)));
            self::assertSame($seed, bin2hex(Bip39::toSeed($mnemonic, 'TREZOR')));
        }
    }

    public function testOfficialSlip10Vector(): void
    {
        $seed = (string) hex2bin('000102030405060708090a0b0c0d0e0f');
        self::assertSame('2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7', bin2hex(Bip39::deriveEd25519($seed, [])));
        self::assertSame('b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2', bin2hex(Bip39::deriveEd25519($seed, [0, 1])));
    }

    public function testMnemonics(): void
    {
        self::assertCount(24, explode(' ', Pteri::generateMnemonic()));
        self::assertCount(12, explode(' ', Pteri::generateMnemonic(12)));
        self::assertTrue(Pteri::isValidMnemonic(Pteri::generateMnemonic()));
        foreach (['', 'hello world', self::PHRASE . 't', str_replace('about', 'abandon', self::PHRASE), "\xff"] as $bad) {
            self::assertFalse(Pteri::isValidMnemonic($bad));
        }
        $messy = "\n " . strtoupper(str_replace(' ', " \u{3000}", self::PHRASE)) . ' ';
        self::assertSame(PteriSigner::fromMnemonic(self::PHRASE)->address, PteriSigner::fromMnemonic($messy)->address);
        $this->expectExceptionMessage('Invalid BIP39');
        PteriSigner::fromMnemonic('hello world');
    }

    public function testBadIndexIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        PteriSigner::fromMnemonic(self::PHRASE, index: -1);
    }

    public function testTamperingIsRejected(): void
    {
        $alice = PteriSigner::generate();
        $bob = PteriSigner::generate();
        $signature = $alice->signMessage('pay 1');
        self::assertTrue(Pteri::verifyMessage(strtoupper($alice->address), 'pay 1', $signature));
        self::assertSame($alice->address, Pteri::signerAddress($signature));
        self::assertFalse(Pteri::verifyMessage($alice->address, 'pay 100', $signature));
        self::assertFalse(Pteri::verifyMessage($bob->address, 'pay 1', $signature));
        $swapped = substr($bob->signMessage('x'), 0, 42) . substr($signature, 42);
        self::assertFalse(Pteri::verifyMessage($bob->address, 'pay 1', $swapped));
        foreach (['', 'junk', str_repeat('!', 128), $signature . "\n", "$signature==="] as $bad) {
            self::assertFalse(Pteri::verifyMessage($alice->address, 'pay 1', $bad));
        }
        self::assertFalse(Pteri::isAddress($alice->address . "\n"));
    }

    public function testSecretsAreNotLeaked(): void
    {
        $wallet = Pteri::generateWallet();
        $signer = PteriSigner::fromPrivateKey($wallet->privateKey);
        $output = print_r($wallet, true) . print_r($signer, true) . json_encode($signer);
        self::assertStringNotContainsString($wallet->privateKey, $output);
        self::assertStringNotContainsString((string) hex2bin($wallet->privateKey), $output);
        try {
            PteriSigner::fromPrivateKey('secret-value');
            self::fail('expected an exception');
        } catch (\InvalidArgumentException $e) {
            self::assertStringNotContainsString('secret-value', $e->getMessage());
        }
        $this->expectException(\LogicException::class);
        serialize($signer);
    }

    public function testTtl(): void
    {
        $signer = PteriSigner::generate();
        self::assertTrue(Pteri::verifyEnvelope(Pteri::signEnvelope($signer, 'x'))->valid); // real clock
        self::assertSame(self::T0 + 60_000, self::make()->envelope->expiresAt);
        foreach ([0, -1, 301, 60_000, NAN, INF] as $ttl) {
            try {
                Pteri::signEnvelope($signer, 'x', ttl: $ttl);
                self::fail("ttl $ttl should be rejected");
            } catch (\InvalidArgumentException $e) {
                self::assertStringContainsString('ttl', $e->getMessage());
            }
        }
    }

    public function testTimeWindowAudienceAndAddress(): void
    {
        $signer = PteriSigner::generate();
        $s = self::make('x', ['ttl' => 10, 'audience' => 'a'], $signer);
        self::assertSame('OK', self::reason($s, ['nowMs' => self::T0 + 39_999, 'audience' => 'a', 'address' => strtoupper($signer->address)]));
        self::assertSame('EXPIRED', self::reason($s, ['nowMs' => self::T0 + 40_000]));
        self::assertSame('EXPIRED', self::reason($s, ['nowMs' => self::T0 + 10_000, 'clockSkew' => 0]));
        self::assertSame('NOT_YET_VALID', self::reason($s, ['nowMs' => self::T0 - 30_001]));
        self::assertSame('TTL_TOO_LONG', self::reason($s, ['maxTtl' => 5]));
        self::assertSame('TTL_TOO_LONG', self::reason(self::edited($s, ['expiresAt' => self::T0 + 300_001]), ['maxTtl' => 9999]));
        self::assertSame('AUDIENCE_MISMATCH', self::reason($s, ['audience' => 'b']));
        self::assertSame('AUDIENCE_MISMATCH', self::reason(self::make(), ['audience' => 'a']));
        self::assertSame('ADDRESS_MISMATCH', self::reason($s, ['address' => PteriSigner::generate()->address]));
    }

    public function testAnyEditBreaksTheSignature(): void
    {
        $signer = PteriSigner::generate();
        $s = self::make('x', ['audience' => 'a'], $signer);
        $edits = [['payload' => 'y'], ['nonce' => str_repeat('A', 22)], ['timestamp' => self::T0 - 1], ['expiresAt' => self::T0 + 1], ['audience' => 'b']];
        foreach ($edits as $edit) {
            self::assertSame('BAD_SIGNATURE', self::reason(self::edited($s, $edit)));
        }
        $asMessage = ['signature' => $signer->signMessage($s->envelope->canonicalize())] + self::edited($s, []);
        self::assertSame('BAD_SIGNATURE', self::reason($asMessage));
    }

    public function testMalformedInputNeverThrows(): void
    {
        foreach ([null, 1, 'x', "\xff", '', '[]', '{}', '{"envelope":{}}', [], new \stdClass(), str_repeat('[', 100_000)] as $bad) {
            self::assertSame('MALFORMED', self::reason($bad));
        }
        $edits = [
            ['nonce' => 'short'], ['nonce' => str_repeat('A', 22) . "\n"], ['nonce' => null], ['timestamp' => 1.5], ['timestamp' => true],
            ['timestamp' => (string) self::T0], ['timestamp' => 2 ** 53], ['payload' => 7], ['extra' => 1], [5 => 1],
            ['audience' => ''], ['audience' => null], ['audience' => str_repeat('a', 257)], ['audience' => str_repeat('🔑', 129)],
        ];
        foreach ($edits as $edit) {
            self::assertSame('MALFORMED', self::reason(self::edited(self::make(), $edit)), (string) json_encode($edit));
        }
        foreach ([2, '1', true, null] as $version) {
            self::assertSame('UNSUPPORTED_VERSION', self::reason(self::edited(self::make(), ['v' => $version])));
        }
        self::assertSame('OK', self::reason(self::edited(self::make(), ['v' => 1.0, 'timestamp' => (float) self::T0])));
    }

    public function testInvalidUtf8PayloadIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        self::make("\xff");
    }

    public function testNonceStores(): void
    {
        $path = (string) tempnam(sys_get_temp_dir(), 'pteri');
        $open = static fn (): PdoNonceStore => new PdoNonceStore(new \PDO("sqlite:$path"));
        $open()->createTable();
        $signer = PteriSigner::generate();
        $memory = new MemoryNonceStore();
        // A new PDO store each time, like separate PHP requests.
        foreach ([static fn (): NonceStore => $memory, $open] as $store) {
            $s = self::make('x', ['nonce' => 'SAME_NONCE_1234567890'], $signer);
            $other = self::make('x', ['nonce' => 'SAME_NONCE_1234567890']);
            self::assertSame('BAD_SIGNATURE', self::reason(self::edited($s, ['payload' => 'evil']), ['nonceStore' => $store()]));
            self::assertSame('OK', self::reason($s, ['nonceStore' => $store()]));
            self::assertSame('REPLAYED', self::reason($s, ['nonceStore' => $store()]));
            self::assertSame('OK', self::reason($other, ['nonceStore' => $store()]));
            self::assertTrue($store()->checkAndSet('a', self::T0 + 10, self::T0));
            self::assertFalse($store()->checkAndSet('a', self::T0 + 10, self::T0 + 5));
            self::assertTrue($store()->checkAndSet('a', self::T0 + 20, self::T0 + 10));
        }
        unlink($path);
    }

    public function testBrokenStoresFailClosed(): void
    {
        $silent = new \PDO('sqlite::memory:', options: [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_SILENT]);
        $full = new MemoryNonceStore(1);
        $full->checkAndSet('a', self::T0 + 1000, self::T0);
        foreach ([$full, new PdoNonceStore(new \PDO('sqlite::memory:')), new PdoNonceStore($silent)] as $broken) { // no table
            self::assertSame('NONCE_STORE_ERROR', self::reason(self::make(), ['nonceStore' => $broken]));
        }
    }
}
