// T5 randomness sanity: 650 JS-generated scalars (8 locks over the levels) are all distinct, each inside its cell as
// qsb2 lays the cells out, each lock's cells a permutation of 0..n-1; min/max gaps of the 2n signed values vs 2L.
// Also: all randomness comes from crypto.getRandomValues (a stubbed source gives identical locks; Math.random is never
// called), the source has no imports/network calls, and randBelow / secureShuffle pass loose uniformity tests.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as V from '../pqsb-vault.js';
import { check, finish, python, VAULT_DIR } from './lib.mjs';

console.log('T5: randomness sanity');
const levels = [88, 80, 64, 72, 87, 95, 88, 80];
const locks = levels.map((level, i) => V.generateLock({ level, network: i % 2 ? 'regtest' : 'main' }));
const input = locks.map(lk => ({ scalars: V.lockToJson(lk).scalars, limits: [...lk.limits], n: lk.n }));
const total = input.reduce((a, x) => a + x.scalars.length, 0);
const py = python('t5_cells.py', input);
check(`${total} scalars (at least 500) from ${locks.length} locks`, total >= 500 && py.total === total);
check('all scalars distinct', py.distinct === total, `${py.distinct} distinct`);
check('every scalar inside its qsb2 cell (offset below the spread)', py.locks.every(l => l.in_cells));
check('each lock\'s cell order is a permutation of 0..n-1 (no duplicate cell), and not the identity',
  py.locks.every(l => l.perm && !l.identity));
const mins = py.locks.map(l => l.min_gap_over_2L), maxs = py.locks.map(l => l.max_gap_over_2L);
check('every lock: min gap of the 2n signed values > 2L', py.locks.every(l => l.min_gap_ok),
  `min gap / 2L per lock: ${mins.map(x => x.toFixed(4)).join(', ')}; max gap / 2L: ${maxs.map(x => x.toFixed(3)).join(', ')}; ` +
  `cell width / 2L = ${py.locks[0].width_over_2L.toFixed(4)}, spread 2^${py.locks[0].spread_log2.toFixed(2)} (n=79), 2^${py.locks[4].spread_log2.toFixed(2)} (n=88)`);
check('offsets inside the cells look uniform (chi-square, 9 df, < 33.7 i.e. p > 1e-4)', py.offset_chi2 < 33.7,
  `chi2 ${py.offset_chi2.toFixed(2)}, buckets ${py.offset_buckets.join(' ')}`);
check('cell orders look shuffled (ascents within 5 sd of a random permutation)',
  Math.abs(py.ascents - py.ascents_expected) < 5 * py.ascents_sd,
  `${py.ascents} ascents, expected ${py.ascents_expected.toFixed(1)} +- ${py.ascents_sd.toFixed(1)}`);

// ---- the source of randomness
const src = readFileSync(join(VAULT_DIR, 'pqsb-vault.js'), 'utf8');
const code = src.replace(/\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
check('source: no import/require, no fetch/XMLHttpRequest/WebSocket, no Math.random, no eval',
  !/\bimport\s*[\s({'"*]|\brequire\s*\(|\bfetch\s*\(|XMLHttpRequest|WebSocket|Math\.random|\beval\s*\(|new Function/.test(code),
  `${src.length} bytes`);
check('source: getRandomValues is the only randomness call', (code.match(/getRandomValues/g) || []).length >= 1 &&
  !/randomBytes|randomUUID|randomInt/.test(code));

const realRandom = Math.random;
Math.random = () => { throw new Error('Math.random called'); };
let noMath = true;
try { V.generateLock({ level: 88 }); V.randBelow(1000n); V.secureShuffle([1, 2, 3, 4]); } catch (e) { noMath = !/Math\.random/.test(e.message); }
Math.random = realRandom;
check('generateLock never calls Math.random', noMath);

// A deterministic stand-in for crypto: if all randomness flows through getRandomValues, two runs give one lock.
const realCrypto = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
function stubbedRun(seed) {
  let x = seed, calls = 0;
  const fake = { getRandomValues(a) { calls++; for (let i = 0; i < a.length; i++) { x = (x * 1103515245 + 12345) >>> 0; a[i] = x >>> 24; } return a; } };
  Object.defineProperty(globalThis, 'crypto', { value: fake, configurable: true, writable: true });
  try { const lk = V.generateLock({ level: 80, network: 'regtest' }); return { json: JSON.stringify(V.lockToJson(lk)), calls }; }
  finally { Object.defineProperty(globalThis, 'crypto', realCrypto); }
}
const s1 = stubbedRun(7), s2 = stubbedRun(7), s3 = stubbedRun(8);
check('with getRandomValues stubbed, the same stream gives the same lock and another stream another lock',
  s1.json === s2.json && s1.json !== s3.json && s1.calls > 0, `${s1.calls} getRandomValues calls a lock`);
Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true, writable: true });
let refused = false;
try { V.generateLock({ level: 88 }); } catch (e) { refused = /getRandomValues/.test(e.message); }
Object.defineProperty(globalThis, 'crypto', realCrypto);
check('with no crypto.getRandomValues, generateLock refuses to make keys', refused);
check('real crypto restored', typeof globalThis.crypto.getRandomValues === 'function' && V.generateLock({ level: 64 }).ops === 201);

// ---- randBelow and secureShuffle
const chi2 = (counts, exp) => counts.reduce((a, c) => a + (c - exp) ** 2 / exp, 0);
const rb = Array(10).fill(0); for (let i = 0; i < 100000; i++) rb[Number(V.randBelow(10n))]++;
check('randBelow(10): 100,000 draws uniform (chi2, 9 df, < 33.7)', chi2(rb, 10000) < 33.7, `chi2 ${chi2(rb, 10000).toFixed(2)}`);
const odd = 3n * (1n << 254n) / 2n; let topHalf = 0, maxSeen = 0n;  // a bound just above 2^254: rejection sampling at work
for (let i = 0; i < 20000; i++) { const v = V.randBelow(odd); if (v >= odd / 2n) topHalf++; if (v > maxSeen) maxSeen = v; if (v >= odd) topHalf = -1e9; }
check('randBelow(1.5 * 2^254): never >= bound, upper half about half of 20,000', topHalf > 9600 && topHalf < 10400, `${topHalf} in the upper half`);
check('randBelow edge cases: randBelow(1) = 0; randBelow(0) throws', V.randBelow(1n) === 0n && (() => { try { V.randBelow(0n); return false; } catch { return true; } })());
const perms = new Map(); for (let i = 0; i < 60000; i++) { const k = V.secureShuffle([0, 1, 2]).join(''); perms.set(k, (perms.get(k) || 0) + 1); }
const pc = [...perms.values()];
check('secureShuffle([0,1,2]): 60,000 shuffles, all 6 orders uniform (chi2, 5 df, < 25.7)', perms.size === 6 && chi2(pc, 10000) < 25.7,
  `chi2 ${chi2(pc, 10000).toFixed(2)}, ${[...perms].map(([k, v]) => k + ':' + v).join(' ')}`);
const pos = Array.from({ length: 10 }, () => Array(10).fill(0));
for (let i = 0; i < 20000; i++) V.secureShuffle([...Array(10).keys()]).forEach((v, j) => pos[v][j]++);
const pchi = pos.flat().reduce((a, c) => a + (c - 2000) ** 2 / 2000, 0);
check('secureShuffle of 10: each item at each place 1/10 of 20,000 (chi2 over 100 cells < 160)', pchi < 160, `chi2 ${pchi.toFixed(1)}`);
finish('T5 randomness');
