// T1 load: the JS CLI writes 48 lock.json files (levels 64,72,80,87,88,95 x networks main, regtest x 4);
// every one must load with qsb2 p2wsh_pins.from_json, and qsb2 tx.p2wsh_address must equal the JS address.
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import * as V from '../pqsb-vault.js';
import { check, finish, freshDir, python, VAULT_DIR } from './lib.mjs';

console.log('T1: JS lock files load in qsb2 from_json with the same address');
const CLI = join(VAULT_DIR, 'cli.mjs');
const cli = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
const root = freshDir('t1');
const PER = 4;
const files = [], jsAddr = new Map();
for (const level of [64, 72, 80, 87, 88, 95]) for (const network of ['main', 'regtest']) {
  const out = join(root, `${level}-${network}`);
  const r = cli('--level', String(level), '--network', network, '--count', String(PER), '--out', out);
  check(`cli.mjs level ${level} ${network}: exit 0`, r.status === 0, r.stderr.trim());
  const printed = [...r.stdout.matchAll(/fund once: (\S+)/g)].map(m => m[1]);
  for (let i = 0; i < PER; i++) {
    const f = join(out, `lock-${i}.json`);
    const d = JSON.parse(readFileSync(f, 'utf8'));
    const lk = V.lockFromJson(d);                       // the JS's own reload
    files.push(f);
    jsAddr.set(f, { address: lk.address, printed: printed[i], level, network, ops: lk.ops, size: lk.script.length, jsLevel: lk.level });
  }
}
check(`${files.length} lock files written (at least 40)`, files.length >= 40);

const got = python('t1_load.py', files);
let same = 0, loaded = 0;
for (const g of got) {
  const js = jsAddr.get(g.file);
  const want = V.LEVELS[js.level];
  const ok = g.ok && g.cls === 'PinLock' && g.address === js.address && g.address === js.printed && g.level === js.level &&
    js.jsLevel === js.level && g.ops === js.ops && g.size === js.size && g.rejson &&
    g.n === want.n && g.k === want.pins && JSON.stringify(g.limits) === JSON.stringify(want.limits);
  loaded += g.ok; same += ok;
  if (!ok) check(`file ${g.file}`, false, JSON.stringify({ g, js }));
}
check(`qsb2 from_json loaded ${loaded}/${files.length} files`, loaded === files.length);
check(`qsb2 p2wsh_address == JS address == CLI output, same layout/ops/size, to_json round trip identical: ${same}/${files.length}`, same === files.length);
const prefixes = files.map(f => jsAddr.get(f)).every(x => x.address.startsWith(x.network === 'main' ? 'bc1q' : 'bcrt1q'));
check('addresses: bc1q on main, bcrt1q on regtest', prefixes);
const sizes = [...new Set(files.map(f => `L${jsAddr.get(f).level}:${jsAddr.get(f).size}B/${jsAddr.get(f).ops}ops`))].join(' ');
check('every lock has 201 counted ops', files.every(f => jsAddr.get(f).ops === 201), sizes);

// CLI guards: no overwrite, no custom layout on main.
const first = files[0], before = readFileSync(first, 'utf8'), mtime = statSync(first).mtimeMs;
const dirOf = first.replace(/[\\/]lock-0\.json$/, '');
const again = cli('--level', '64', '--network', 'main', '--count', '1', '--out', dirOf);
check('cli.mjs refuses to overwrite an existing lock file', again.status !== 0 && readFileSync(first, 'utf8') === before &&
  statSync(first).mtimeMs === mtime && readdirSync(dirOf).length === PER, again.stderr.trim());
const custom = cli('--network', 'main', '--limits', Array(9).fill(59).join(','), '--n', '79', '--pins', '4', '--out', join(root, 'custom-main'));
check('cli.mjs refuses a custom layout on main', custom.status !== 0, custom.stderr.trim());
finish('T1 load');
