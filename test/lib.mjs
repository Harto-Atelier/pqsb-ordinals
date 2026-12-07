// Shared helpers for the qsb2 compatibility tests (t1..t6). Not a test itself.
// Python always runs isolated: python -I -B, from this test folder, never from inside the qsb2 repo.
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const TEST_DIR = dirname(fileURLToPath(import.meta.url));
export const VAULT_DIR = dirname(TEST_DIR);
// Espresso Systems' reference package, from a clone of github.com/EspressoSystems/PQSB (not included here).
export const QSB2_REPO = process.env.QSB2_REPO ||
  join(VAULT_DIR, 'third_party', 'PQSB', 'pqai-btc-everything', 'implementation-app');
export const SOLVER = process.env.PQSB_SOLVER ||
  join(QSB2_REPO, 'solver', process.platform === 'win32' ? 'search.exe' : 'search');

let failed = 0, passed = 0;
export function check(name, ok, detail = '') {
  if (ok) passed++; else failed++;
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? '   [' + detail + ']' : ''}`);
  return ok;
}
export function finish(title) {
  console.log(`${failed ? 'FAIL' : 'PASS'} ${title}: ${passed} checks passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

/** A fresh folder under test/out for this run's files (test-only secrets). */
export function freshDir(prefix) {
  const base = join(TEST_DIR, 'out');
  mkdirSync(base, { recursive: true });
  return mkdtempSync(join(base, prefix + '-'));
}

/** Runs test/<script>.py with python -I -B; input is written to a JSON file passed as argv[1]; stdout is JSON. */
export function python(script, input, extraArgs = [], { timeout = 30 * 60 * 1000 } = {}) {
  const dir = freshDir('py');
  const inFile = join(dir, 'input.json');
  writeFileSync(inFile, JSON.stringify(input));
  const r = spawnSync('python', ['-I', '-B', join(TEST_DIR, script), inFile, ...extraArgs], {
    cwd: TEST_DIR, encoding: 'utf8', maxBuffer: 1 << 29, timeout, env: { ...process.env, QSB2_REPO },
  });
  if (r.status !== 0) throw new Error(`python ${script} failed (${r.status}): ${r.stderr || r.error}`);
  if (r.stderr) process.stderr.write(r.stderr);
  const lines = r.stdout.trim().split('\n');
  return JSON.parse(lines[lines.length - 1]);
}
