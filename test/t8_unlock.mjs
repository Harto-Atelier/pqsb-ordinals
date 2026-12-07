// T8 browser Unlock (onchain/unlock/pqsb-unlock.js): the spend it builds is byte-identical to unlock.mjs's
// (qsb2 `p2wsh spend` with Espresso's CUDA solver: set QSB2_REPO and PQSB_SOLVER, see README).
//   1. Prueba A (mainnet, level 80, already spent in b1839a41…): at the spend's own sequence and locktime the JS
//      kernel test and qsb2 test pass and the witness and the whole transaction are the same bytes. Read-only.
//   2. The CPU engine's first test lets through every locktime the exact kernel test of the strictest position takes.
//   3. Regtest locks (test limits, level 64, level 72; level 80 with --level80): unlock.mjs and buildSpend with the
//      CPU workers, same lock, outpoint, amount, destination (Taproot or P2WSH) and fee: the same hex.
// No real PARASITE lock is used. Secrets of test locks stay in test/out.
//   node test/t8_unlock.mjs [--level80] [--count N]
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, copyFileSync } from 'node:fs';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { randomBytes } from 'node:crypto';
import { availableParallelism } from 'node:os';
import * as V from '../pqsb-vault.js';
import * as U from '../onchain/unlock/pqsb-unlock.js';
import { check, finish, freshDir, VAULT_DIR, SOLVER } from './lib.mjs';
import { existsSync } from 'node:fs';

const args = process.argv.slice(2);
const COUNT = Number(args[args.indexOf('--count') + 1]) || 3;
console.log('T8: browser Unlock vs unlock.mjs');

// ---- 1. Prueba A: a mainnet spend kept privately by the author (its lock file is a secret): skipped when absent
if (!existsSync(join(VAULT_DIR, 'prueba-A/lock-0.json'))) console.log('  skip Prueba A: prueba-A/ is not in the public repo (t9_public.mjs checks the same with public regtest fixtures)');
else {
  const lock = U.lockFromJson({ ...JSON.parse(readFileSync(join(VAULT_DIR, 'prueba-A/lock-0.json'), 'utf8')), spent_by: null });
  const want = readFileSync(join(VAULT_DIR, 'prueba-A/lock-0.spend.hex'), 'utf8').trim();
  const wtx = U.parseTx(want);
  const P = U.prepare(lock);
  const tx = U.makeTx(wtx.inputs[0].txid, wtx.inputs[0].vout, wtx.outputs[0].value, wtx.outputs[0].spk);
  const job = U.seqJob(P, tx, 15000, wtx.inputs[0].sequence & 0x7fffffff);
  const dig = U.digestsAt(job, wtx.locktime);
  tx.locktime = wtx.locktime;
  check('Prueba A: level 80, expected tries and run size as qsb2 (3708037265.78, 28)', lock.level === 80 &&
    U.ownerTries(lock) === 3708037265.7800674 && U.groupOf(lock) === 28);
  const kern = U.kernelPasses(P, dig), sol = U.pythonSolution(P, dig);
  check('Prueba A: the kernel test and qsb2\'s test pass at its sequence and locktime', kern && !!sol);
  tx.inputs[0].witness = U.witnessOf(P, dig, sol);
  check('Prueba A: the same transaction, byte for byte (txid b1839a41…)', U.toHex(U.serializeTx(tx)) === want, U.txidOf(tx));
  check('Prueba A: the CPU engine\'s first test lets its locktime through',
    (U.cpuScan(U.engineJob(P, job), wtx.locktime - 500, 1000, 4096) || []).includes(wtx.locktime));
}

// ---- 2. the engine's first test is a superset of the exact one (test limits: many pass)
{
  const lock = V.generateLock({ network: 'regtest', limits: Array(9).fill(59), n: 79, pins: 4 });
  const P = U.prepare(lock);
  const tx = U.makeTx(randomBytes(32).toString('hex'), 1, 20000, U.decodeAddress(U.encodeAddress('regtest', 1, randomBytes(32)), 'regtest').spk);
  const job = U.seqJob(P, tx, 22000, 7);
  const ej = U.engineJob(P, job), g = P.order[0];
  const [a, L] = [1n << BigInt(8 * (59 - 28) - 9), (1n << BigInt(8 * (59 - 28) - 1)) - 1n];
  const N = V.CURVE.n;
  const hits = new Set(U.cpuScan(ej, 600000000, 3000, 1 << 20));
  let exact = 0, missed = 0;
  for (let lt = 600000000; lt < 600003000; lt++) {
    const d = U.digestsAt(job, lt);
    const base = (((d[g + 1] % N - d[g] % N) * 2n) % N + N) % N;
    const pass = P.targets.some(([v]) => { const t = ((base - v) % N + N) % N; const u = t < N - t ? t : N - t; return a <= u && u <= L; });
    if (pass) { exact++; if (!hits.has(lt)) missed++; }
  }
  check('engine first test: no locktime the exact test takes is missed (3,000 locktimes, test limits)', missed === 0 && exact > 0,
    `${exact} exact, ${hits.size} let through`);
  const dd = job.dds[3];
  check('midstate digests equal sha256d of the preimage', (() => { tx.inputs[0].sequence = 0x80000007; tx.locktime = 612345678;
    return V.bytesToBig(V.sha256(V.sha256(U.bip143Preimage(tx, P.scriptCodes[3], 22000)))) === U.digestsAt(job, 612345678)[3]; })());
}

// ---- 3. regtest spends: unlock.mjs (qsb2 + CUDA) vs the browser code (CPU workers)
const threads = Math.max(2, availableParallelism() - 2);
const engine = U.cpuEngine({ threads, NodeWorker: Worker });
const dir = freshDir('t8');
const layouts = [['test limits', { limits: Array(9).fill(59), n: 79, pins: 4 }], ['level 64', { level: 64 }], ['level 72', { level: 72 }]];
if (args.includes('--level80')) layouts.push(['level 80', { level: 80 }]);
let k = 0;
for (const [name, layout] of layouts) {
  for (let c = 0; c < (layout.level === 80 ? 1 : COUNT); c++, k++) {
    const lock = V.generateLock({ network: 'regtest', ...layout });
    const file = join(dir, `lock-${k}.json`);
    writeFileSync(file, JSON.stringify(V.lockToJson(lock)));
    copyFileSync(file, join(dir, `lock-${k}.orig.json`));
    const txid = randomBytes(32).toString('hex'), vout = k % 3;
    const amount = 1500 + (k * 7919) % 20000;
    const toVault = k % 4 === 3;
    const to = U.encodeAddress('regtest', toVault ? 0 : 1, randomBytes(32));
    const rate = 1 + (k % 2);
    const fee = Math.ceil(rate * U.VSIZE_MAX);
    const t0 = Date.now();
    const r = spawnSync(process.execPath, [join(VAULT_DIR, 'unlock.mjs'), '--lock', file, '--outpoint', `${txid}:${vout}`, '--to', to,
      '--fee-rate', String(rate), '--amount', String(amount), '--network', 'regtest', '--solver', SOLVER], { encoding: 'utf8', cwd: VAULT_DIR, timeout: 30 * 60e3 });
    const ref = r.status === 0 ? readFileSync(join(dir, `lock-${k}.spend.hex`), 'utf8').trim() : null;
    const tRef = (Date.now() - t0) / 1000;
    if (!check(`${name} #${c}: unlock.mjs wrote a spend`, !!ref, (r.stderr || '').trim().split('\n').slice(-2).join(' | '))) continue;
    const got = await U.buildSpend({ lock: U.lockFromJson(readFileSync(join(dir, `lock-${k}.orig.json`), 'utf8')), outpoint: `${txid}:${vout}`,
      amount, to, fee, engine });
    const spentBy = JSON.parse(readFileSync(file, 'utf8')).spent_by;
    check(`${name} #${c}: the same transaction (${toVault ? 'P2WSH' : 'Taproot'}, ${amount} sats, ${rate} sat/vB)`, got.hex === ref && got.txid === spentBy,
      `seq ${got.seq}, locktime ${got.locktime}, ${got.tries.toLocaleString('en')} tries, ${got.rejected} reports refused by qsb2's test, ${got.seconds.toFixed(1)} s (unlock.mjs ${tRef.toFixed(1)} s)`);
  }
}
engine.dispose();
finish('T8 unlock');
