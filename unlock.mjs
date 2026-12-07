#!/usr/bin/env node
// Unlock: spends a PQSB vault to one address (normally the owner's Taproot), from the command line.
// Uses Espresso Systems' reference tool (qsb2, github.com/EspressoSystems/PQSB, tested at commit 944bc93) and its
// CUDA solver. Neither is included here: clone that repo and build the solver (see README).
//
//   node unlock.mjs --lock my-vault.lock.json --outpoint <txid>:<vout> --to bc1p... --fee-rate 1
//        [--amount SATS]           read from mempool.space if not given (public data)
//        [--network main]          mainnet by default; regtest/test for tests
//        [--qsb2 DIR]              Espresso's implementation-app folder (or env QSB2_REPO)
//        [--solver PATH]           the built solver (or env PQSB_SOLVER; default DIR/solver/search[.exe])
//        [--keep-offset N ...]     a sat offset in the vault output that must reach the destination (an inscription);
//                                  repeat it for several. Default 0: the inscription on the first sat
//        [--python PATH] [--any-dest]
//
// --lock takes a plain lock.json or a .lock.enc (encrypted with lockbox.mjs; asks for PQSB_PASS).
// Writes <lock>.spend.hex (the signed transaction, to broadcast at mempool.space/tx/push or with your node) and marks
// the vault as spent (spent_by) in the same file. It never broadcasts anything by itself.
//
// Destination: the owner's Taproot or the owner's own vault (P2WSH bc1q…, 62 characters, made by the owner).
// Ordinals: 1 input -> 1 output, so the inscribed sat (offset 0 of the vault) lands at offset 0 of the output.
// The fee comes out of the sats in the vault: about 1,075 vB, reckoned on 1,080.
import { readFileSync, writeFileSync, renameSync, mkdtempSync, rmSync, existsSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { lockFromJson } from './pqsb-vault.js';
import { encryptLock, decryptLock, passphrase } from './lockbox.mjs';

process.on('uncaughtException', e => { console.error('error: ' + e.message); process.exit(1); });
const HERE = dirname(fileURLToPath(import.meta.url));
const VSIZE_MAX = 1080;                       // level 80/88 to Taproot: 1,073 vB at most; a small margin

function usage(msg) {
  if (msg) console.error('error: ' + msg);
  console.error('usage: node unlock.mjs --lock FILE --outpoint TXID:VOUT --to ADDR --fee-rate SAT_PER_VB [--amount SATS] [--network main] [--qsb2 DIR] [--solver PATH] [--keep-offset N ...] [--python PATH] [--any-dest]');
  process.exit(2);
}

const opts = { network: 'main', qsb2: process.env.QSB2_REPO || join(HERE, 'third_party', 'PQSB', 'pqai-btc-everything', 'implementation-app'),
  solver: process.env.PQSB_SOLVER, python: 'python' };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--any-dest') { opts.anyDest = true; continue; }
  if (argv[i] === '--keep-offset') { (opts.keep ||= []).push(Number(argv[++i])); continue; }
  const m = /^--(lock|outpoint|to|fee-rate|amount|network|qsb2|solver|python)$/.exec(argv[i]);
  if (!m || i + 1 >= argv.length) usage('unknown or incomplete option ' + argv[i]);
  opts[m[1]] = argv[++i];
}
for (const k of ['lock', 'outpoint', 'to', 'fee-rate']) if (!opts[k]) usage('--' + k + ' is required');
const [txid, vout] = opts.outpoint.split(':');
if (!/^[0-9a-f]{64}$/.test(txid) || !/^\d+$/.test(vout ?? '')) usage('--outpoint must be <64 hex txid>:<vout>');
const rate = Number(opts['fee-rate']);
if (!(rate >= 1 && rate <= 200)) usage('--fee-rate: 1 to 200 sat/vB');
// Destinations: the owner's Taproot (bc1p…, the piece leaves the vault) or the owner's own PQSB vault
// (a P2WSH bc1q… of 62 characters, made by the owner: the piece goes from our vault to theirs and never leaves a vault).
const toVault = /^bc1q[02-9ac-hj-np-z]{58}$/.test(opts.to);
if (opts.network === 'main' && !opts.to.startsWith('bc1p') && !toVault && !opts.anyDest)
  usage('the destination is neither a Taproot address (bc1p...) nor a vault (P2WSH bc1q..., 62 characters). --any-dest to send anyway');
opts.solver ||= join(opts.qsb2, 'solver', process.platform === 'win32' ? 'search.exe' : 'search');
if (!existsSync(join(opts.qsb2, 'qsb2'))) usage('qsb2 not found in ' + opts.qsb2 + ': clone github.com/EspressoSystems/PQSB and pass --qsb2 (see README)');
if (!existsSync(opts.solver)) usage('solver not found: ' + opts.solver + ' (build it, see README)');

// 1) The vault
const lockPath = resolve(opts.lock);
const encrypted = lockPath.endsWith('.enc');
const pass = encrypted ? passphrase() : null;
const lockText = encrypted ? decryptLock(readFileSync(lockPath, 'utf8'), pass) : readFileSync(lockPath, 'utf8');
const lock = lockFromJson(lockText);                       // refuses a damaged file
if (lock.network !== opts.network) usage(`the lock is for ${lock.network}, not ${opts.network}`);
if (lock.spentBy) { console.error(`this vault was already spent by ${lock.spentBy}: a second spend would reveal more`); process.exit(1); }

// 2) The output that funds it (public)
const api = { main: 'https://mempool.space/api', test: 'https://mempool.space/testnet/api', signet: 'https://mempool.space/signet/api' }[opts.network];
let amount = opts.amount ? Number(opts.amount) : null, fundingHex = null;
if (api) {
  const tx = await (await fetch(`${api}/tx/${txid}`)).json();
  const out = tx.vout?.[Number(vout)];
  if (!out) { console.error('that output does not exist'); process.exit(1); }
  if (out.scriptpubkey_address !== lock.address) { console.error(`output ${opts.outpoint} pays ${out.scriptpubkey_address}, not this vault ${lock.address}`); process.exit(1); }
  if (amount !== null && amount !== out.value) { console.error(`--amount ${amount} but the output holds ${out.value}`); process.exit(1); }
  amount = out.value;
  fundingHex = (await (await fetch(`${api}/tx/${txid}/hex`)).text()).trim();
  const spent = await (await fetch(`${api}/tx/${txid}/outspend/${vout}`)).json();
  if (spent.spent) { console.error(`that output is already spent, by ${spent.txid}`); process.exit(1); }
} else if (amount === null) usage('--amount is required off mainnet/testnet/signet');
const fee = Math.ceil(rate * VSIZE_MAX);
if (amount - fee < 330) { console.error(`a fee of ${fee} sats leaves ${amount - fee}: under 330, nothing could be paid out`); process.exit(1); }
// 1 input -> 1 output: the sat at offset k of the vault output lands at offset k of the new output if k < what it pays,
// and goes to the miners otherwise. Refuse a spend that would lose an inscription to the fee.
const keep = opts.keep || [0];
const lost = keep.filter(k => !Number.isSafeInteger(k) || k < 0 || k >= amount - fee);
if (lost.length) { console.error(`the sat at offset ${lost[0]} (an inscription) would go to the fee: only offsets 0 to ${amount - fee - 1} reach the destination. Lower --fee-rate`); process.exit(1); }
if (!opts.keep) console.log('assuming the inscription is on the first sat of the vault output (offset 0); pass --keep-offset N if it is not');
if (opts.to.toLowerCase() === lock.address) { console.error('the destination is this same vault'); process.exit(1); }
if (toVault) console.log('destination is a vault (P2WSH): make sure the OWNER made it and holds its lock file, not us');
console.log(`vault ${lock.address} (level ${lock.level}), ${amount} sats -> ${opts.to}: ${amount - fee} sats, fee ${fee} (${rate} sat/vB)`);

// 3) Search and sign with qsb2 (in a temporary folder that is deleted)
const work = mkdtempSync(join(tmpdir(), 'pqsb-unlock-'));
try {
  const tmpLock = join(work, 'lock.json');
  writeFileSync(tmpLock, lockText, { mode: 0o600 });
  const args = ['-B', '-m', 'qsb2', 'p2wsh', 'spend', tmpLock, '--outpoint', opts.outpoint, '--amount', String(amount),
    '--to', opts.to, '--fee', String(fee), '--solver', resolve(opts.solver)];
  if (fundingHex) { writeFileSync(join(work, 'funding.hex'), fundingHex); args.push('--funding', join(work, 'funding.hex')); }
  const r = spawnSync(opts.python, args, { cwd: opts.qsb2, stdio: 'inherit',
    env: { ...process.env, PYTHONIOENCODING: 'utf-8', PYTHONDONTWRITEBYTECODE: '1' } });
  if (r.status !== 0) { console.error('qsb2 refused or failed: nothing written, the vault is untouched'); process.exit(1); }
  const spendHex = readFileSync(join(work, 'lock.spend.hex'), 'utf8').trim();
  const updated = readFileSync(tmpLock, 'utf8');
  const spentBy = JSON.parse(updated).spent_by;

  // 4) Save: the transaction, and the vault marked as spent
  const base = lockPath.replace(/\.lock\.enc$|\.enc$|\.json$/, '');
  writeFileSync(base + '.spend.hex', spendHex + '\n', { mode: 0o600 });
  const next = lockPath + '.new';
  writeFileSync(next, encrypted ? encryptLock(updated, pass) : updated, { mode: 0o600 });
  renameSync(next, lockPath);
  console.log(`\nspend ${spentBy}\n  ${base}.spend.hex\nNot broadcast. Paste the hex at https://mempool.space/tx/push (or your node's sendrawtransaction).`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
