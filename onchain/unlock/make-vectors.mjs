// Test vectors for the browser self-test and the page: regtest locks, and the spend unlock.mjs (qsb2 + CUDA solver)
// builds for each, written to ../../test/out/vectors/<name>.json. Test locks only, never a real one.
//   node make-vectors.mjs [level ...]      (default: 72 80)
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import * as V from '../../pqsb-vault.js';
import * as U from './pqsb-unlock.js';
const VAULT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const out = join(VAULT, 'test', 'out', 'vectors');
mkdirSync(out, { recursive: true });
const levels = process.argv.slice(2).map(Number);
for (const level of levels.length ? levels : [72, 80]) {
  const lock = V.generateLock({ level, network: 'regtest' });
  const json = V.lockToJson(lock);
  const tmp = join(out, `regtest-${level}.tmp.json`);
  writeFileSync(tmp, JSON.stringify(json));
  const txid = randomBytes(32).toString('hex'), vout = 0, amount = 1500, rate = 1;
  const to = U.encodeAddress('regtest', 1, randomBytes(32));
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [join(VAULT, 'unlock.mjs'), '--lock', tmp, '--outpoint', `${txid}:${vout}`, '--to', to,
    '--fee-rate', String(rate), '--amount', String(amount), '--network', 'regtest'], { encoding: 'utf8', cwd: VAULT });
  if (r.status !== 0) { console.error(r.stderr); process.exit(1); }
  const hex = readFileSync(join(out, `regtest-${level}.tmp.spend.hex`), 'utf8').trim();
  rmSync(tmp); rmSync(join(out, `regtest-${level}.tmp.spend.hex`));
  const v = { name: `regtest-${level}`, lock: json, outpoint: `${txid}:${vout}`, amount, to, fee: Math.ceil(rate * U.VSIZE_MAX), hex,
    txid: U.txidOf(U.parseTx(hex)), unlockSeconds: (Date.now() - t0) / 1000 };
  writeFileSync(join(out, v.name + '.json'), JSON.stringify(v));
  const t = U.parseTx(hex);
  console.log(`${v.name}: ${v.txid}  seq ${t.inputs[0].sequence & 0x7fffffff}, locktime ${t.locktime}, unlock.mjs ${v.unlockSeconds.toFixed(1)} s`);
}
