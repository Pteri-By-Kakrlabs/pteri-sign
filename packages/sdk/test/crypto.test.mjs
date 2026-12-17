import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import * as pteri from '../dist/esm/index.js';

const hex = (h) => pteri.hexToBytes(h);
const PHRASE =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

// Official BIP39 vectors (trezor/python-mnemonic vectors.json), passphrase "TREZOR".
const BIP39 = [
  ['00000000000000000000000000000000', PHRASE, 'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04'],
  ['7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f', 'legal winner thank year wave sausage worth useful legal winner thank yellow', '2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607'],
  ['ffffffffffffffffffffffffffffffff', 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong', 'ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069'],
  ['000000000000000000000000000000000000000000000000', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent', '035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa'],
  ['0000000000000000000000000000000000000000000000000000000000000000', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art', 'bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8'],
  ['8080808080808080808080808080808080808080808080808080808080808080', 'letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless', 'c0c519bd0e91a2ed54357d9d1ebef6f5af218a153624cf4f2da911a0ed8f7a09e2ef61af0aca007096df430022f7a2b6fb91661a9589097069720d015e4e982f'],
  ['ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote', 'dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad'],
  ['9e885d952ad362caeb4efe34a8e91bd2', 'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic', '274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028'],
];

describe('BIP39 official test vectors', () => {
  for (const [entropy, mnemonic, seed] of BIP39) {
    test(entropy, async () => {
      assert.equal(await pteri.entropyToMnemonic(hex(entropy)), mnemonic);
      assert.equal(await pteri.isValidMnemonic(mnemonic), true);
      assert.equal(pteri.bytesToHex(await pteri.mnemonicToEntropy(mnemonic)), entropy);
      assert.equal(pteri.bytesToHex(await pteri.mnemonicToSeed(mnemonic, 'TREZOR')), seed);
    });
  }
});

describe('SLIP-0010 Ed25519 test vector 1', () => {
  const seed = hex('000102030405060708090a0b0c0d0e0f');
  test('m', async () =>
    assert.equal(pteri.bytesToHex(await pteri.slip10DeriveEd25519(seed, [])), '2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7'));
  test("m/0'", async () =>
    assert.equal(pteri.bytesToHex(await pteri.slip10DeriveEd25519(seed, [0])), '68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3'));
  test("m/0'/1'", async () =>
    assert.equal(pteri.bytesToHex(await pteri.slip10DeriveEd25519(seed, [0, 1])), 'b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2'));
  test('rejects out-of-range indices', async () => {
    await assert.rejects(pteri.slip10DeriveEd25519(seed, [-1]), RangeError);
    await assert.rejects(pteri.slip10DeriveEd25519(seed, [0x80000000]), RangeError);
  });
});

describe('seed phrases', () => {
  test('generates valid 12 and 24 word phrases', async () => {
    assert.equal((await pteri.generateMnemonic()).split(' ').length, 24);
    assert.equal((await pteri.generateMnemonic(12)).split(' ').length, 12);
    assert.equal(await pteri.isValidMnemonic(await pteri.generateMnemonic()), true);
  });

  test('derivation tolerates spacing and case', async () => {
    const a = await pteri.walletFromMnemonic(PHRASE);
    const b = await pteri.walletFromMnemonic('  ' + PHRASE.toUpperCase().replace(/ /g, '   '));
    assert.deepEqual(b, a);
    assert.equal(a.path, "m/44'/7337'/0'/0'/0'");
  });

  test('passphrase, account and index each change the wallet', async () => {
    const base = (await pteri.walletFromMnemonic(PHRASE)).address;
    assert.notEqual((await pteri.walletFromMnemonic(PHRASE, { passphrase: 'x' })).address, base);
    assert.notEqual((await pteri.walletFromMnemonic(PHRASE, { account: 1 })).address, base);
    assert.notEqual((await pteri.walletFromMnemonic(PHRASE, { index: 1 })).address, base);
  });

  test('rejects bad checksums and unknown words', async () => {
    await assert.rejects(pteri.walletFromMnemonic(PHRASE.replace('about', 'abandon')), /Invalid BIP39/);
    assert.equal(await pteri.isValidMnemonic('hello world'), false);
    assert.equal(await pteri.isValidMnemonic(PHRASE.replace('about', 'aboutt')), false);
  });
});

describe('sign / verify', async () => {
  const alice = await pteri.generateWallet();
  const bob = await pteri.generateWallet();

  test('pt-address derived from the public key', async () => {
    assert.match(alice.address, /^pt[0-9a-f]{40}$/);
    assert.equal(pteri.isAddress(alice.address), true);
    assert.equal(await pteri.addressFromPublicKey(alice.publicKey), alice.address);
  });

  test('restores the same wallet from the private key', async () => {
    assert.deepEqual(await pteri.walletFromPrivateKey(alice.privateKey), alice);
  });

  test('signs, verifies, reports the signer; deterministic', async () => {
    const sig = await pteri.signMessage(alice.privateKey, 'hello pteri');
    assert.equal(await pteri.verifyMessage(alice.address, 'hello pteri', sig), true);
    assert.equal(await pteri.verifyMessage(alice.address.toUpperCase(), 'hello pteri', sig), true);
    assert.equal(await pteri.signerAddress(sig), alice.address);
    assert.equal(await pteri.signMessage(alice.privateKey, 'hello pteri'), sig);
  });

  test('rejects tampered message, wrong address, swapped key, flipped bit', async () => {
    const sig = await pteri.signMessage(alice.privateKey, 'pay 1');
    assert.equal(await pteri.verifyMessage(alice.address, 'pay 100', sig), false);
    assert.equal(await pteri.verifyMessage(bob.address, 'pay 1', sig), false);

    const bytes = pteri.base64urlToBytes(sig);
    const swapped = bytes.slice();
    swapped.set(hex(bob.publicKey), 0);
    assert.equal(await pteri.verifyMessage(bob.address, 'pay 1', pteri.bytesToBase64url(swapped)), false);

    const flipped = bytes.slice();
    flipped[95] ^= 1;
    assert.equal(await pteri.verifyMessage(alice.address, 'pay 1', pteri.bytesToBase64url(flipped)), false);
  });

  test('a raw Ed25519 signature without the Pteri prefix is rejected', async () => {
    const pkcs8 = new Uint8Array([...hex('302e020100300506032b657004220420'), ...hex(alice.privateKey)]);
    const key = await crypto.subtle.importKey('pkcs8', pkcs8, 'Ed25519', false, ['sign']);
    const raw = new Uint8Array(await crypto.subtle.sign('Ed25519', key, new TextEncoder().encode('msg')));
    const forged = pteri.bytesToBase64url(new Uint8Array([...hex(alice.publicKey), ...raw]));
    assert.equal(await pteri.verifyMessage(alice.address, 'msg', forged), false);
  });

  test('never throws on garbage', async () => {
    assert.equal(await pteri.verifyMessage(alice.address, 'msg', 'junk'), false);
    assert.equal(await pteri.verifyMessage('', '', ''), false);
    assert.equal(await pteri.verifyMessage(null, null, null), false);
    assert.equal(await pteri.verifyMessage(alice.address, 'msg', '!'.repeat(128)), false);
    assert.equal(await pteri.signerAddress('junk'), null);
  });

  test('rejects malformed private keys', async () => {
    await assert.rejects(pteri.signMessage('abc', 'x'), /privateKey must be 32 bytes/);
    await assert.rejects(pteri.walletFromPrivateKey('zz'.repeat(32)), /privateKey/);
  });
});

describe('PteriSigner', () => {
  test('matches signMessage and hides the private key', async () => {
    const w = await pteri.generateWallet();
    const signer = await pteri.PteriSigner.fromPrivateKey(w.privateKey);
    assert.equal(signer.address, w.address);
    assert.equal(signer.publicKey, w.publicKey);
    assert.equal(await signer.signMessage('x'), await pteri.signMessage(w.privateKey, 'x'));
    assert.ok(!JSON.stringify(signer).includes(w.privateKey));
    assert.ok(Object.isFrozen(signer));
  });

  test('fromMnemonic carries the path', async () => {
    const s = await pteri.PteriSigner.fromMnemonic(PHRASE, { index: 3 });
    assert.equal(s.path, "m/44'/7337'/0'/0'/3'");
  });

  test('generate() makes distinct signers', async () => {
    const [a, b] = await Promise.all([pteri.PteriSigner.generate(), pteri.PteriSigner.generate()]);
    assert.notEqual(a.address, b.address);
  });
});
