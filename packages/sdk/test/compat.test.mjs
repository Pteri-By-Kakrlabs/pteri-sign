// Byte-for-byte compatibility with the reference node:crypto implementation.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import * as pteri from '../dist/esm/index.js';

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

test('vectors use the frozen prefix and coin type', () => {
  assert.equal(vectors.messagePrefix, pteri.MESSAGE_PREFIX);
  assert.equal(vectors.coinType, pteri.PTERI_COIN_TYPE);
});

for (const v of vectors.mnemonicWallets) {
  test(`mnemonic wallet ${v.path} pass=${JSON.stringify(v.passphrase)}`, async () => {
    const w = await pteri.walletFromMnemonic(v.mnemonic, {
      passphrase: v.passphrase,
      account: v.account,
      index: v.index,
    });
    assert.deepEqual(w, {
      privateKey: v.privateKey,
      publicKey: v.publicKey,
      address: v.address,
      path: v.path,
    });
    const signer = await pteri.PteriSigner.fromMnemonic(v.mnemonic, {
      passphrase: v.passphrase,
      account: v.account,
      index: v.index,
    });
    for (const s of v.signatures) {
      assert.equal(await pteri.signMessage(v.privateKey, s.message), s.signature);
      assert.equal(await signer.signMessage(s.message), s.signature);
      assert.equal(await pteri.verifyMessage(v.address, s.message, s.signature), true);
    }
  });
}

for (const v of vectors.privateKeyWallets) {
  test(`private key wallet ${v.address}`, async () => {
    const w = await pteri.walletFromPrivateKey(v.privateKey);
    assert.deepEqual(w, { privateKey: v.privateKey, publicKey: v.publicKey, address: v.address });
    for (const s of v.signatures) {
      assert.equal(await pteri.signMessage(v.privateKey, s.message), s.signature);
    }
  });
}

test('the published Swagger example still verifies', async () => {
  assert.equal(
    await pteri.verifyMessage(
      'ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9',
      'hello pteri',
      'aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y-rxhFeOxCox5J1prnoqVNQtB6yuZuxBnRpbLPmGyRUmePgtmV_MZtWxKLB6ocXjvyeQnPbf3g5oNofeVP1G8wG',
    ),
    true,
  );
});

test('string and equivalent UTF-8 bytes produce the same signature', async () => {
  const v = vectors.privateKeyWallets[0];
  const m = 'unicode: ünïcödé ✓ 日本語';
  assert.equal(
    await pteri.signMessage(v.privateKey, new TextEncoder().encode(m)),
    await pteri.signMessage(v.privateKey, m),
  );
});
