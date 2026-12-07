// T3 negative: damaged lock.json files are refused by qsb2 from_json (and by the JS lockFromJson); secrets that break
// the setup rules are refused by the JS lockFromSecrets, with the same verdict as qsb2 PinLock's check_setup, at the
// boundaries of each rule (one past each boundary is accepted by both).
import * as V from '../pqsb-vault.js';
import { check, finish, python } from './lib.mjs';

console.log('T3: damaged files and bad secrets are refused');
const N = V.CURVE.n;
const hex64 = v => v.toString(16).padStart(64, '0');
const base = V.generateLock({ level: 88, network: 'regtest' });
const other = V.generateLock({ level: 88, network: 'regtest' });
const good = V.lockToJson(base);
const clone = () => JSON.parse(JSON.stringify(good));
const flipHexAt = (h, i) => h.slice(0, i) + ((parseInt(h[i], 16) ^ 1).toString(16)) + h.slice(i + 1);

// ---------------------------------------------------------------- damaged files
const files = [];
const addFile = (name, mutate, want) => { const j = clone(); mutate(j); files.push({ name, json: j, want }); };
addFile('control: the file as written', () => {}, true);
addFile('one scalar + 1', j => { j.scalars[5] = hex64(BigInt('0x' + j.scalars[5]) + 1n); }, false);
addFile('one scalar: last hex digit flipped', j => { j.scalars[40] = flipHexAt(j.scalars[40], 63); }, false);
addFile('one scalar replaced by another lock\'s scalar', j => { j.scalars[0] = hex64(other.scalars[0]); }, false);
addFile('two scalars exchanged', j => { [j.scalars[0], j.scalars[1]] = [j.scalars[1], j.scalars[0]]; }, false);
addFile('a scalar added (80 scalars)', j => { j.scalars.push(hex64(other.scalars[3])); }, false);
addFile('key + 1', j => { j.key = hex64(BigInt('0x' + j.key) + 1n); }, false);
addFile('key replaced by another lock\'s key', j => { j.key = hex64(other.key); }, false);
addFile('script: last byte changed', j => { j.script = flipHexAt(j.script, j.script.length - 1); }, false);
addFile('script: one byte in the middle changed', j => { j.script = flipHexAt(j.script, 2000); }, false);
addFile('script: one commitment byte changed', j => { j.script = flipHexAt(j.script, 10); }, false);
addFile('script: last byte cut off', j => { j.script = j.script.slice(0, -2); }, false);
addFile('script: another lock\'s script', j => { j.script = V.toHex(other.script); }, false);
addFile('pins 4 -> 3', j => { j.pins = 3; }, false);
addFile('limits[0] 55 -> 56', j => { j.limits[0] = 56; }, false);

// ---------------------------------------------------------------- secrets against the setup rules
const L = V.windowHalfWidth(59), half = (N - 1n) / 2n, lo = L + 1n, hi = half - L;
const width = (hi - lo + 1n) / 79n;
const cellOf = s => (s - lo) / width;
const at = c => base.scalars.findIndex(s => cellOf(s) === BigInt(c));
const secrets = [];
const addSecrets = (name, mutate, want, keyOverride) => {
  const s = [...base.scalars]; mutate(s);
  secrets.push({ name, scalars: s.map(hex64), key: hex64(keyOverride ?? base.key), limits: [...base.limits], pins: base.pins, want });
};
const set = (c, v) => s => { s[at(c)] = v; };
const C = 40;                                                   // a middle cell
const a = base.scalars[at(C)];
addSecrets('control', () => {}, true);
addSecrets('s = 0', set(0, 0n), false);
addSecrets('s = 1', set(0, 1n), false);
addSecrets('s = L (lower bound, excluded)', set(0, L), false);
addSecrets('s = L + 1 (lowest allowed)', set(0, L + 1n), true);
addSecrets('s = (N-1)/2 + 1 (above the low half)', set(78, half + 1n), false);
addSecrets('s = (N-1)/2 (its own mirror N-s is 1 away)', set(78, half), false);
addSecrets('s = (N-1)/2 - L (highest allowed: mirror gap 2L+1)', set(78, hi), true);
addSecrets('s = (N-1)/2 - L + 1 (mirror gap 2L-1)', set(78, hi + 1n), false);
addSecrets('s = N + 5 (not below the group order)', set(0, N + 5n), false);
addSecrets('two scalars equal (same commitment)', set(C + 1, a), false);
addSecrets('s_b = s_a + 2L (gap exactly 2L)', set(C + 1, a + 2n * L), false);
addSecrets('s_b = s_a + 2L + 1 (gap 2L+1)', set(C + 1, a + 2n * L + 1n), true);
addSecrets('s_b = s_a - 2L (gap exactly 2L)', set(C - 1, a - 2n * L), false);
addSecrets('s_b = s_a - 2L - 1 (gap 2L+1)', set(C - 1, a - 2n * L - 1n), true);
addSecrets('s_b = s_a + 1', set(C + 1, a + 1n), false);
addSecrets('key = N - 1 (largest key)', () => {}, true, N - 1n);
addSecrets('key = 1 (smallest key)', () => {}, true, 1n);

const layouts = [
  { name: 'level 88 layout', limits: [55, 59, 59, 59, 59, 59, 59, 59, 59], n: 79, pins: 4, want: true },
  { name: 'test layout 59x9, n 79, pins 4', limits: Array(9).fill(59), n: 79, pins: 4, want: true },
  { name: '59x2, n 126, pins 0 (cells wide enough)', limits: [59, 59], n: 126, pins: 0, want: true },
  { name: '59x2, n 127, pins 0 (cells too narrow)', limits: [59, 59], n: 127, pins: 0, want: false },
  { name: '59x9, n 90, pins 4 (over 201 ops)', limits: Array(9).fill(59), n: 90, pins: 4, want: false },
];

const py = python('t3_negative.py', { files, secrets, generate: layouts });
const jsTry = fn => { try { fn(); return { ok: true }; } catch (e) { return { ok: false, error: e.message }; } };

files.forEach((f, i) => {
  const p = py.files[i], j = jsTry(() => V.lockFromJson(f.json));
  check(`file "${f.name}": qsb2 from_json ${f.want ? 'loads' : 'refuses'}; JS lockFromJson agrees`,
    p.ok === f.want && j.ok === f.want, `qsb2: ${p.ok ? 'loaded' : p.error}; JS: ${j.ok ? 'loaded' : j.error}`);
});
secrets.forEach((s, i) => {
  const p = py.secrets[i], j = jsTry(() => V.lockFromSecrets({ scalars: s.scalars, key: s.key, limits: s.limits, pins: s.pins }));
  check(`secrets "${s.name}": JS lockFromSecrets ${s.want ? 'accepts' : 'refuses'}; qsb2 PinLock agrees`,
    j.ok === s.want && p.ok === s.want, `JS: ${j.ok ? 'accepted' : j.error}; qsb2: ${p.ok ? 'accepted' : p.error}`);
});
for (const k of [0n, N, N + 1n]) {
  const j = jsTry(() => V.lockFromSecrets({ scalars: base.scalars, key: k, limits: base.limits, pins: base.pins }));
  check(`JS refuses key = ${k === 0n ? '0' : k === N ? 'N' : 'N + 1'}`, !j.ok, j.error);
}
for (const bad of [-1n, '-1', 'zz', '0x', '1'.repeat(65), 1.5]) {
  const s = [...base.scalars]; s[0] = bad;
  const j = jsTry(() => V.lockFromSecrets({ scalars: s, key: base.key, limits: base.limits, pins: base.pins }));
  check(`JS refuses scalar ${typeof bad === 'string' ? JSON.stringify(bad.length > 10 ? bad.slice(0, 6) + '...' : bad) : String(bad)}`, !j.ok, j.error);
}
layouts.forEach((g, i) => {
  const p = py.generate[i], j = jsTry(() => V.generateLock({ network: 'regtest', limits: g.limits, n: g.n, pins: g.pins }));
  check(`layout "${g.name}": JS generateLock ${g.want ? 'makes it' : 'refuses'}; qsb2 PinLock.generate agrees`,
    j.ok === g.want && p.ok === g.want, `JS: ${j.ok ? 'made' : j.error}; qsb2: ${p.ok ? 'made' : p.error}`);
});
const unknown = jsTry(() => V.generateLock({ level: 81 }));
check('JS generateLock refuses an unknown level', !unknown.ok, unknown.error);
finish('T3 negative');
