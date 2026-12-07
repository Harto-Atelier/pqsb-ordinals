// Makes the public regtest fixtures in test/fixtures/: a throwaway regtest lock, the vault output it spends, the
// destination, the fee, and the spend that Espresso Systems' reference tool builds for it (unlock.mjs -> qsb2
// `p2wsh spend` with its solver). t9_public.mjs then checks, with Node only, that the browser code builds the same
// bytes. Needs QSB2_REPO and PQSB_SOLVER (see README). The keys are made here, for tests: never fund these addresses.
//   node test/make-fixtures.mjs
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomBytes } from 'node:crypto';
import * as V from '../pqsb-vault.js';
import * as U from '../onchain/unlock/pqsb-unlock.js';
import { VAULT_DIR, TEST_DIR, QSB2_REPO, SOLVER } from './lib.mjs';

const cases = [
  { name: 'regtest-64-taproot', level: 64, kind: 1, amount: 1500, rate: 1 },
  { name: 'regtest-72-p2wsh', level: 72, kind: 0, amount: 4321, rate: 2 },
];
mkdirSync(join(TEST_DIR, 'fixtures'), { recursive: true });
for (const c of cases) {
  const work = mkdtempSync(join(tmpdir(), 'pqsb-fixture-'));
  try {
    const lock = V.generateLock({ level: c.level, network: 'regtest' });
    const json = V.lockToJson(lock);
    const file = join(work, 'v.json');
    writeFileSync(file, JSON.stringify(json));
    const outpoint = randomBytes(32).toString('hex') + ':' + (c.level % 3);
    const to = U.encodeAddress('regtest', c.kind, randomBytes(32));
    const fee = Math.ceil(c.rate * U.VSIZE_MAX);
    const r = spawnSync(process.execPath, [join(VAULT_DIR, 'unlock.mjs'), '--lock', file, '--outpoint', outpoint, '--to', to,
      '--fee-rate', String(c.rate), '--amount', String(c.amount), '--network', 'regtest', '--qsb2', QSB2_REPO, '--solver', SOLVER],
      { encoding: 'utf8', cwd: VAULT_DIR });
    if (r.status !== 0) { console.error(r.stdout, r.stderr); process.exit(1); }
    const hex = readFileSync(join(work, 'v.spend.hex'), 'utf8').trim();
    const fx = {
      note: 'THROWAWAY REGTEST KEYS, made for this test. Never fund these addresses on any network.',
      made_with: 'unlock.mjs -> qsb2 p2wsh spend (github.com/EspressoSystems/PQSB @ 944bc93) with its solver',
      name: c.name, lock: json, address: lock.address, outpoint, amount: c.amount, to, fee, keep: [0], hex, txid: U.txidOf(U.parseTx(hex)),
    };
    writeFileSync(join(TEST_DIR, 'fixtures', c.name + '.json'), JSON.stringify(fx, null, 1) + '\n');
    console.log(`${c.name}: ${fx.txid}`);
  } finally { rmSync(work, { recursive: true, force: true }); }
}
