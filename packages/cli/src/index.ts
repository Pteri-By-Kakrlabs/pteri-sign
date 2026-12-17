#!/usr/bin/env node
/*
 * pteri — local wallet CLI. Runs on your machine; nothing is sent anywhere.
 *
 *   pteri new [12|24]                                  new seed phrase wallet
 *   pteri restore [index]                              show address for PTERI_MNEMONIC
 *   pteri sign "<message>" [index]                     sign with PTERI_MNEMONIC
 *   pteri sign-key <privateKeyHex> "<message>"         sign with a raw key
 *   pteri verify <address> "<message>" <signature>     exit 0 = VALID, 1 = INVALID
 *   pteri envelope "<payload>" [--ttl s] [--aud host] [--index n]
 *   pteri verify-envelope <json|-> [--aud host] [--address pt…]
 *
 * The seed phrase and optional BIP39 passphrase come from PTERI_MNEMONIC and
 * PTERI_PASSPHRASE so they stay out of shell history.
 */
import {
  generateMnemonic,
  PteriSigner,
  signEnvelope,
  signMessage,
  verifyEnvelope,
  verifyMessage,
  walletFromMnemonic,
} from '@pteri/sdk';

const USAGE = `usage:
  pteri new [12|24]
  pteri restore [index]
  pteri sign "<message>" [index]
  pteri sign-key <privateKeyHex> "<message>"
  pteri verify <address> "<message>" <signature>
  pteri envelope "<payload>" [--ttl seconds] [--aud audience] [--index n]
  pteri verify-envelope <json | -> [--aud audience] [--address pt…]

env: PTERI_MNEMONIC (seed phrase), PTERI_PASSPHRASE (optional)`;

function fail(message: string): never {
  console.error(message);
  process.exit(1);
}

/** Split argv into positionals and --flag value pairs. */
function parse(argv: string[]) {
  const positional: string[] = [];
  const flags: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const v = argv[i + 1];
      if (v === undefined) fail(`missing value for ${a}`);
      flags[a.slice(2)] = v;
      i++;
    } else positional.push(a);
  }
  return { positional, flags };
}

function need(args: string[], n: number, usage: string) {
  if (args.length < n) fail(`usage: pteri ${usage}`);
}

function mnemonicFromEnv(): string {
  const m = process.env.PTERI_MNEMONIC;
  if (!m) fail('Set PTERI_MNEMONIC (and optionally PTERI_PASSPHRASE) first.');
  return m;
}

function int(value: string | undefined, name: string, fallback: number): number {
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0) fail(`${name} must be a non-negative integer`);
  return n;
}

async function readStdin(): Promise<string> {
  let s = '';
  for await (const chunk of process.stdin) s += chunk;
  return s;
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { positional: args, flags } = parse(rest);
  const passphrase = process.env.PTERI_PASSPHRASE ?? '';

  switch (cmd) {
    case 'new': {
      const mnemonic = await generateMnemonic(args[0] === '12' ? 12 : 24);
      const w = await walletFromMnemonic(mnemonic, { passphrase });
      console.log(`seed phrase: ${mnemonic}`);
      console.log('             ^ write this down offline. Anyone with it owns the wallet.');
      if (passphrase) console.log('passphrase:  (from PTERI_PASSPHRASE). Also required to restore.');
      console.log(`path:        ${w.path}`);
      console.log(`address:     ${w.address}`);
      console.log(`publicKey:   ${w.publicKey}`);
      return;
    }
    case 'restore': {
      const w = await walletFromMnemonic(mnemonicFromEnv(), { passphrase, index: int(args[0], 'index', 0) });
      console.log(`path:       ${w.path}`);
      console.log(`address:    ${w.address}`);
      console.log(`publicKey:  ${w.publicKey}`);
      return;
    }
    case 'sign': {
      need(args, 1, 'sign "<message>" [index]');
      const signer = await PteriSigner.fromMnemonic(mnemonicFromEnv(), { passphrase, index: int(args[1], 'index', 0) });
      console.log(`address:   ${signer.address}`);
      console.log(`signature: ${await signer.signMessage(args[0])}`);
      return;
    }
    case 'sign-key':
      need(args, 2, 'sign-key <privateKeyHex> "<message>"');
      console.log(await signMessage(args[0], args[1]));
      return;
    case 'verify': {
      need(args, 3, 'verify <address> "<message>" <signature>');
      const ok = await verifyMessage(args[0], args[1], args[2]);
      console.log(ok ? 'VALID' : 'INVALID');
      process.exit(ok ? 0 : 1);
    }
    // falls through (unreachable)
    case 'envelope': {
      need(args, 1, 'envelope "<payload>" [--ttl seconds] [--aud audience] [--index n]');
      const signer = await PteriSigner.fromMnemonic(mnemonicFromEnv(), {
        passphrase,
        index: int(flags.index, '--index', 0),
      });
      const signed = await signEnvelope(signer, args[0], {
        ttlMs: int(flags.ttl, '--ttl', 60) * 1000,
        audience: flags.aud,
      });
      console.log(JSON.stringify(signed, null, 2));
      return;
    }
    case 'verify-envelope': {
      need(args, 1, 'verify-envelope <json | -> [--aud audience] [--address pt…]');
      const text = args[0] === '-' ? await readStdin() : args[0];
      let signed: unknown;
      try {
        signed = JSON.parse(text);
      } catch {
        fail('INVALID: MALFORMED (not JSON)');
      }
      const r = await verifyEnvelope(signed, { audience: flags.aud, address: flags.address });
      if (r.valid) {
        console.log('VALID');
        console.log(`signer:    ${r.signer}`);
        console.log(`expiresAt: ${new Date(r.envelope.expiresAt).toISOString()}`);
        console.log(`payload:   ${r.envelope.payload}`);
        process.exit(0);
      }
      console.log(`INVALID: ${r.reason}`);
      process.exit(1);
    }
    // falls through (unreachable)
    case undefined:
    case 'help':
    case '--help':
    case '-h':
      console.log(USAGE);
      return;
    default:
      fail(`unknown command: ${cmd}\n\n${USAGE}`);
  }
}

main().catch((e: Error) => fail(`pteri: ${e.message}`));
