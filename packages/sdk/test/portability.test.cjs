// CommonJS entry point works, and the build has no Node-only APIs.
const assert = require('node:assert/strict');
const { readdirSync, readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');

test('require() entry point', async () => {
  const pteri = require('@pteri/sdk');
  const w = await pteri.generateWallet();
  const sig = await pteri.signMessage(w.privateKey, 'cjs');
  assert.equal(await pteri.verifyMessage(w.address, 'cjs', sig), true);
});

test('dist contains no node: imports, Buffer, process or require', () => {
  for (const dir of ['esm', 'cjs']) {
    const root = join(__dirname, '..', 'dist', dir);
    for (const f of readdirSync(root).filter((f) => f.endsWith('.js'))) {
      const src = readFileSync(join(root, f), 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/^\s*\/\/.*$/gm, '');
      assert.doesNotMatch(src, /\bnode:|\bBuffer\b|\bprocess\./, `${dir}/${f}`);
      const requires = [...src.matchAll(/require\("([^"]+)"\)/g)].map((m) => m[1]);
      for (const r of requires) assert.match(r, /^\.\//, `${dir}/${f} requires ${r}`);
    }
  }
});
