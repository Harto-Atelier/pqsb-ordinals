// T6 (optional): a REAL level-80 spend of a JS lock, found by qsb2 solver.search on the CUDA solver, built here from
// Espresso's solver/ (github.com/EspressoSystems/PQSB; on Windows built with solver-windows/build_win.bat: MSVC 2019
// + nvcc, with win_compat.h for clock_gettime). First a test-layout lock as a warm-up, then two level-80 locks (~2^31.8 expected tries each).
// Prints SKIP if there is no solver (set PQSB_SOLVER, or build it in QSB2_REPO/solver).
import { existsSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import * as V from '../pqsb-vault.js';
import { check, finish, freshDir, python, VAULT_DIR, SOLVER } from './lib.mjs';

console.log('T6: real level-80 spend of a JS lock with the CUDA solver');
if (!existsSync(SOLVER)) { console.log('SKIP T6 solver: no solver at ' + SOLVER + ' (build the solver, see README; or set PQSB_SOLVER)'); process.exit(0); }
const dir = freshDir('t6');
const cli = (...a) => spawnSync(process.execPath, [join(VAULT_DIR, 'cli.mjs'), ...a], { encoding: 'utf8' });
const r1 = cli('--network', 'regtest', '--limits', Array(9).fill(59).join(','), '--n', '79', '--pins', '4', '--out', join(dir, 'test'));
const r2 = cli('--network', 'regtest', '--level', '80', '--count', '2', '--out', join(dir, 'l80'));
check('cli.mjs writes a test-layout lock and a level-80 lock', r1.status === 0 && r2.status === 0, (r1.stderr + r2.stderr).trim());
const items = [join(dir, 'test', 'lock-0.json'), join(dir, 'l80', 'lock-0.json'), join(dir, 'l80', 'lock-1.json')].map((file, i) => {
  const lk = V.lockFromJson(readFileSync(file, 'utf8'));
  return { file, spk: V.toHex(V.scriptPubKeyOf(lk)), out: i === 1 ? 'p2wsh' : 'p2wpkh', level: lk.level };
});
const got = python('t6_solver.py', items, [SOLVER]);
got.forEach((g, i) => {
  const name = items[i].level ? `level ${items[i].level} JS lock #${i}` : 'test-layout JS lock';
  check(`${name}: solver.search found a spend; model.run accepts; relay rules hold`, g.accepted && g.relay.length === 0,
    `${g.why}; 2^${g.tries_log2.toFixed(2)} tries (expected 2^${g.expected_log2.toFixed(2)}), solver ${g.solver_seconds} s, wall ${g.wall_seconds} s; ` +
    `T lengths ${g.T_lengths.join(',')}; ${g.vsize} vB; sequence/locktime ${g.seq_locktime.join('/')}`);
  check(`${name}: T of each position has its level's exact length`, JSON.stringify(g.T_lengths) === JSON.stringify(g.limits));
  check(`${name}: refused with one satoshi less paid`, g.minus_one[0] === false, g.minus_one[1]);
});
finish('T6 solver');
