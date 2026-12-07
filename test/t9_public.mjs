// T9 (Node only, no qsb2 needed): the browser Unlock code against the public regtest fixtures in test/fixtures/.
//   1. For each fixture, buildSpend (CPU workers) makes the exact bytes that Espresso's reference tool made
//      (make-fixtures.mjs), and the inscribed sat lands where it should: one input (the vault output), one output to
//      the destination paying amount - fee, and offset k of the vault output at offset k of the new output.
//   2. Inscriptions are never lost to the fee: lostOffsets, buildSpend and unlock.mjs refuse a spend that would.
//   node test/t9_public.mjs
import { readdirSync, readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir, availableParallelism } from 'node:os';
import { spawnSync } from 'node:child_process';
import { Worker } from 'node:worker_threads';
import * as U from '../onchain/unlock/pqsb-unlock.js';
import { check, finish, TEST_DIR, VAULT_DIR } from './lib.mjs';

console.log('T9: public fixtures and inscription offsets');
const engine = U.cpuEngine({ threads: Math.max(2, availableParallelism() - 2), NodeWorker: Worker });
const dir = join(TEST_DIR, 'fixtures');
const fixtures = readdirSync(dir).filter(f => f.endsWith('.json')).map(f => JSON.parse(readFileSync(join(dir, f), 'utf8')));
check('there are fixtures', fixtures.length >= 2, String(fixtures.length));

// ---- 1. the same bytes, and the inscribed sat lands where it should
for (const fx of fixtures) {
  const lock = U.lockFromJson(fx.lock);
  check(`${fx.name}: the lock rebuilds its address`, lock.address === fx.address);
  const t0 = Date.now();
  const got = await U.buildSpend({ lock, outpoint: fx.outpoint, amount: fx.amount, to: fx.to, fee: fx.fee, keep: fx.keep, engine });
  check(`${fx.name}: the same signed transaction as the reference tool, byte for byte`, got.hex === fx.hex && got.txid === fx.txid,
    `${got.txid}, ${got.tries.toLocaleString('en')} tries, ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  const tx = U.parseTx(fx.hex);
  const [txid, vout] = fx.outpoint.split(':');
  check(`${fx.name}: one input, the vault output`, tx.inputs.length === 1 && tx.inputs[0].txid === txid && tx.inputs[0].vout === Number(vout));
  const out = fx.amount - fx.fee;
  check(`${fx.name}: one output, to the destination, paying amount - fee`, tx.outputs.length === 1 && tx.outputs[0].value === out &&
    U.toHex(tx.outputs[0].spk) === U.toHex(U.decodeAddress(fx.to, 'regtest').spk), `${out} sats`);
  for (const k of fx.keep) check(`${fx.name}: the inscription on offset ${k} lands at ${fx.txid.slice(0, 8)}…:0:${k}`, k < tx.outputs[0].value);
}

// ---- 2. never lose an inscription to the fee
check('lostOffsets: offsets at or past what stays are lost, and odd values are refused',
  JSON.stringify(U.lostOffsets([0, 419, 420, 1000, -1, 1.5, '3'], 420)) === JSON.stringify([420, 1000, -1, 1.5, '3']));
check('lostOffsets: nothing to keep, nothing lost', U.lostOffsets(undefined, 420).length === 0 && U.lostOffsets([], 420).length === 0);
{
  const fx = fixtures[0], out = fx.amount - fx.fee;
  for (const k of [out, out + 500]) {
    let err = '';
    try { await U.buildSpend({ lock: U.lockFromJson(fx.lock), outpoint: fx.outpoint, amount: fx.amount, to: fx.to, fee: fx.fee, keep: [0, k], engine }); }
    catch (e) { err = e.message; }
    check(`buildSpend refuses to sign when an inscription on offset ${k} would go to the fee (${out} sats stay)`, /would go to the fee/.test(err), err.slice(0, 90));
  }
  // unlock.mjs refuses before it runs anything (a fake qsb2 folder and solver: they are never reached)
  const work = mkdtempSync(join(tmpdir(), 'pqsb-t9-'));
  try {
    mkdirSync(join(work, 'qsb2'));
    const file = join(work, 'v.json');
    writeFileSync(file, JSON.stringify(fx.lock));
    const run = extra => spawnSync(process.execPath, [join(VAULT_DIR, 'unlock.mjs'), '--lock', file, '--outpoint', fx.outpoint, '--to', fx.to,
      '--fee-rate', '1', '--amount', String(fx.amount), '--network', 'regtest', '--qsb2', work, '--solver', process.execPath, ...extra], { encoding: 'utf8' });
    const r = run(['--keep-offset', '0', '--keep-offset', String(out)]);
    check(`unlock.mjs refuses an inscription on offset ${out} with ${out} sats left`, r.status === 1 && /would go to the fee/.test(r.stderr), r.stderr.trim().slice(0, 90));
    check('the lock file is untouched after a refusal', JSON.parse(readFileSync(file, 'utf8')).spent_by == null);
  } finally { rmSync(work, { recursive: true, force: true }); }
}
engine.dispose();
finish('T9 public fixtures');
