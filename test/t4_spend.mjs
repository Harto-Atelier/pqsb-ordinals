// T4 spend under test limits: the JS CLI writes 4 locks with the layout of qsb2 PinLock.level(80, test=True)
// (9 positions all at 59 bytes, n = 79, 4 pins) on regtest; qsb2 loads each, finds a spend with the lock's Python
// search, builds the witness, and model.run (BIP 143, legacy=False) accepts it, with the P2WSH relay rules met;
// the same witness is refused with the output changed by one satoshi (and other changes).
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as V from '../pqsb-vault.js';
import { check, finish, freshDir, python, VAULT_DIR } from './lib.mjs';

console.log('T4: spends of JS locks at test limits, judged by qsb2 model.run');
const COUNT = 4;
const dir = freshDir('t4');
const r = spawnSync(process.execPath, [join(VAULT_DIR, 'cli.mjs'), '--network', 'regtest', '--limits', Array(9).fill(59).join(','),
  '--n', '79', '--pins', '4', '--count', String(COUNT), '--out', dir], { encoding: 'utf8' });
check('cli.mjs writes the test-layout locks', r.status === 0, r.stderr.trim());
const items = [];
for (let i = 0; i < COUNT; i++) {
  const file = join(dir, `lock-${i}.json`);
  const lk = V.lockFromJson(readFileSync(file, 'utf8'));
  items.push({ file, spk: V.toHex(V.scriptPubKeyOf(lk)), out: i % 2 ? 'p2wsh' : 'p2wpkh' });
}
const t0 = Date.now();
const got = python('t4_spend.py', items);
console.log(`  (qsb2 side took ${((Date.now() - t0) / 1000).toFixed(1)} s)`);
let spent = 0;
for (const g of got) {
  const name = `lock ${g.file.split(/[\\/]/).slice(-1)[0]} -> ${g.out}`;
  check(`${name}: layout is PinLock.level(80, test=True)'s, and the JS scriptPubKey is OP_0 SHA256(script)`,
    JSON.stringify(g.layout) === JSON.stringify([Array(9).fill(59), 79, 4]) && g.spk_matches);
  if (!check(`${name}: the Python search found a spend`, g.found, `${g.tries} tries (expected ${g.expected_tries}), ${g.search_seconds} s`)) continue;
  const ok = g.accepted && g.relay.length === 0 && g.witness_script_is_lock && g.left <= g.cutoff && g.vsize <= g.vsize_bound;
  spent += ok;
  check(`${name}: model.run accepts, relay rules hold`, ok,
    `${g.why}; ${g.witness_items} witness items, peak stack ${g.peak}, ${g.vsize}/${g.vsize_bound} vB, arrangements left ${g.left} <= ${g.cutoff}, relay ${JSON.stringify(g.relay)}`);
  for (const [what, [acc, why]] of Object.entries(g.refusals))
    check(`${name}: refused with ${what}`, acc === false, why);
}
check(`${spent} of ${COUNT} JS locks spent and verified (at least 3)`, spent >= 3);
finish('T4 spend');
