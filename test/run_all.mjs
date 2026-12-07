// Reruns every qsb2 compatibility test and prints one PASS/FAIL (or SKIP) line per test.
//   QSB2_REPO=<PQSB clone>/pqai-btc-everything/implementation-app node test/run_all.mjs [--quiet]
// Required: T1 load, T2 cross-check, T3 negative, T4 spend, T5 randomness, T7 hardening. Optional: T6 CUDA solver (SKIP if not
// built). Extras: the author's primitives.test.mjs and locks.test.mjs. Also checks that the qsb2 repo was not touched.
import { spawnSync } from 'node:child_process';
import { readdirSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { QSB2_REPO, TEST_DIR } from './lib.mjs';

const quiet = process.argv.includes('--quiet');
function snapshot(dir, out = new Map()) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== '.git') snapshot(p, out); }
    else { const s = statSync(p); out.set(p, `${s.size}:${s.mtimeMs}`); }
  }
  return out;
}
const before = snapshot(QSB2_REPO);
rmSync(join(TEST_DIR, 'out'), { recursive: true, force: true });   // test-only lock files of earlier runs

const tests = [
  ['T1 load (48 JS lock files -> qsb2 from_json, same address)', 't1_load.mjs'],
  ['T2 cross-check (216 JS -> qsb2 PinLock, 216 qsb2 -> JS lockFromSecrets)', 't2_cross.mjs'],
  ['T3 negative (damaged files, setup-rule boundaries)', 't3_negative.mjs'],
  ['T4 spend at test limits (qsb2 search, witness, model.run)', 't4_spend.mjs'],
  ['T5 randomness sanity (650 scalars, cells, gaps, sources)', 't5_random.mjs'],
  ['T6 optional: real level-80 spend with the CUDA solver', 't6_solver.mjs'],
  ['T7 hardening (broken RNG refused, main layouts only, network required, spent_by kept)', 't7_hardening.mjs'],
  ['extra: author primitives.test.mjs', 'primitives.test.mjs'],
  ['extra: author locks.test.mjs', 'locks.test.mjs'],
];
let failed = 0;
const lines = [];
for (const [name, file] of tests) {
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [join(TEST_DIR, file)], { cwd: TEST_DIR, encoding: 'utf8', maxBuffer: 1 << 28 });
  const secs = ((Date.now() - t0) / 1000).toFixed(1);
  const out = (r.stdout || '') + (r.stderr || '');
  if (!quiet) process.stdout.write(out.split('\n').map(l => '    ' + l).join('\n') + '\n');
  const skipped = /^SKIP /m.test(out) && r.status === 0;
  const ok = r.status === 0;
  if (!ok) failed++;
  const fails = out.split('\n').filter(l => /^\s*FAIL\b/.test(l)).length;
  lines.push(`${skipped ? 'SKIP' : ok ? 'PASS' : 'FAIL'} ${name}  (${secs} s${!ok ? `, exit ${r.status}, ${fails} failing checks` : ''})`);
}
const after = snapshot(QSB2_REPO);
const changed = [...new Set([...before.keys(), ...after.keys()])].filter(k => before.get(k) !== after.get(k));
if (changed.length) failed++;
lines.push(`${changed.length ? 'FAIL' : 'PASS'} the qsb2 repo is unchanged (${after.size} files)${changed.length ? ': ' + changed.slice(0, 5).join(', ') : ''}`);
console.log('\n' + lines.join('\n'));
console.log(failed ? `FAIL overall: ${failed} failed` : 'PASS overall');
process.exit(failed ? 1 : 0);
