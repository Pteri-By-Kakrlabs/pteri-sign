// Runtime-agnostic smoke test (Node, Deno, Bun, browsers): no node: imports.
import * as pteri from '../dist/esm/index.js';

const fail = (m) => {
  throw new Error('smoke test failed: ' + m);
};
const phrase =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const w = await pteri.walletFromMnemonic(phrase);
if (w.address !== 'ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9') fail('address ' + w.address);
const sig = await pteri.signMessage(w.privateKey, 'hello pteri');
if (sig !== 'aooaj79fkYajNuG8azdIxJWvF7YS3OOUiARj3zo06y-rxhFeOxCox5J1prnoqVNQtB6yuZuxBnRpbLPmGyRUmePgtmV_MZtWxKLB6ocXjvyeQnPbf3g5oNofeVP1G8wG') fail('signature');
if (!(await pteri.verifyMessage(w.address, 'hello pteri', sig))) fail('verify');
const signer = await pteri.PteriSigner.generate();
const env = await pteri.signEnvelope(signer, '{"ok":true}', { audience: 'smoke' });
const r = await pteri.verifyEnvelope(JSON.parse(JSON.stringify(env)), { audience: 'smoke', nonceStore: new pteri.MemoryNonceStore() });
if (!r.valid) fail('envelope ' + r.reason);
console.log('smoke ok');
