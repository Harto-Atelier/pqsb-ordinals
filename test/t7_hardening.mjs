// T7 hardening regressions (review findings):
//  - a broken randomness source (no-op, returns a new array, constant, all 0xff, repeating) is refused, never a lock,
//    and never an endless loop;
//  - main accepts only the layouts of LEVELS (generateLock, lockFromSecrets, lockFromJson); test networks still allow
//    custom layouts; a lock file must name its network;
//  - the level is derived from the layout; addressOf always uses the lock's own network;
//  - spent_by survives a reload; invalid JSON gives a fixed message; scripts over 3,600 bytes are refused.
import { randomBytes } from 'node:crypto';
import * as V from '../pqsb-vault.js';
import { check, finish } from './lib.mjs';

console.log('T7: hardening regressions');
const realCrypto = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
const withSource = (gv, fn) => {
  Object.defineProperty(globalThis, 'crypto', { value: { getRandomValues: gv }, configurable: true, writable: true });
  try { return fn(); } finally { Object.defineProperty(globalThis, 'crypto', realCrypto); }
};
const attempt = fn => { try { return { ok: true, value: fn() }; } catch (e) { return { ok: false, error: e.message }; } };

// ---------------------------------------------------------------- broken randomness
const block64 = randomBytes(64);
let streamAt = 0;
const sources = {
  'no-op (returns the array unfilled)': a => a,
  'no-op (returns undefined)': () => undefined,
  'returns a new filled array (buggy polyfill)': a => randomBytes(a.length),
  'fills with 1': a => a.fill(1),
  'fills with 0xff': a => a.fill(0xff),
  'fills with 0': a => a.fill(0),
  'repeats one 64-byte block from the start of each call': a => { for (let i = 0; i < a.length; i++) a[i] = block64[i % 64]; return a; },
  'a 64-byte stream that repeats across calls': a => { for (let i = 0; i < a.length; i++) a[i] = block64[streamAt++ % 64]; return a; },
  'mostly zero bits (each byte has one bit set)': a => { for (let i = 0; i < a.length; i++) a[i] = 1 << (randomBytes(1)[0] & 7); return a; },
};
for (const [name, gv] of Object.entries(sources)) {
  const t0 = Date.now();
  const r = withSource(gv, () => attempt(() => V.generateLock({ level: 88 })));
  const ms = Date.now() - t0;
  check(`broken source "${name}": generateLock refuses, within 5 s`, !r.ok && /randomness source looks broken/.test(r.error) && ms < 5000,
    r.ok ? `MADE A LOCK key=${r.value.key} ${r.value.address}` : `${r.error}; ${ms} ms`);
}
// Passes the 32-byte health blocks (calls 1, 2 of each draw) but the draw itself (call 3) is zero except its last byte.
let callNo = 0;
const sly = withSource(a => { if (++callNo % 3) a.set(randomBytes(a.length)); else { a.fill(0); a[a.length - 1] = 1 + (callNo & 0x7f); } return a; },
  () => attempt(() => V.generateLock({ level: 88 })));
check('a source that passes the health test but gives tiny draws is refused by generateLock\'s post-conditions',
  !sly.ok && /randomness source looks broken/.test(sly.error), sly.ok ? `MADE A LOCK key=${sly.value.key}` : sly.error);
const rb = withSource(a => a.fill(0xff), () => attempt(() => V.randBelow(10n)));
check('randBelow(10) with a source stuck at 0xff throws instead of looping', !rb.ok && /broken/.test(rb.error), rb.error);
const ok = attempt(() => V.generateLock({ level: 88 }));
check('with the real crypto restored, generateLock works (key above 2^128)', ok.ok && ok.value.key >= 1n << 128n && ok.value.level === 88);

// ---------------------------------------------------------------- layouts on main
const TEST = { limits: Array(9).fill(59), n: 79, pins: 4 };
const mainCustom = [
  ['test layout 59x9, n 79, pins 4', TEST],
  ['limits [59], n 1, pins 0', { limits: [59], n: 1, pins: 0 }],
  ['limits 40x6, n 79, pins 4', { limits: Array(6).fill(40), n: 79, pins: 4 }],
  ['level 88 limits with pins 0', { limits: [...V.LEVELS[88].limits], n: 79, pins: 0 }],
];
for (const [name, layout] of mainCustom) {
  const r = attempt(() => V.generateLock({ network: 'main', ...layout }));
  check(`generateLock on main refuses custom layout "${name}"`, !r.ok && /only the layouts of LEVELS/.test(r.error), r.ok ? r.value.address : r.error);
}
check('generateLock with no network (main by default) refuses a custom layout', !attempt(() => V.generateLock(TEST)).ok);
const reg = V.generateLock({ network: 'regtest', ...TEST });
check('a custom layout is still allowed on regtest (level null)', reg.level === null && reg.address.startsWith('bcrt1'));
const regJson = V.lockToJson(reg);
const asMain = attempt(() => V.lockFromSecrets({ scalars: reg.scalars, key: reg.key, limits: reg.limits, pins: reg.pins, network: 'main' }));
check('lockFromSecrets refuses the test layout on main', !asMain.ok && /only the layouts of LEVELS/.test(asMain.error), asMain.error);
const asMainDefault = attempt(() => V.lockFromSecrets({ scalars: reg.scalars, key: reg.key, limits: reg.limits, pins: reg.pins }));
check('lockFromSecrets with no network (main) refuses the test layout', !asMainDefault.ok);
const fileMain = attempt(() => V.lockFromJson({ ...regJson, network: 'main' }));
check('lockFromJson refuses a test-layout file that says main', !fileMain.ok && /only the layouts of LEVELS/.test(fileMain.error), fileMain.error);
for (const [what, net] of [['missing', undefined], ['null', null], ['a number', 1]]) {
  const j = { ...regJson }; if (net === undefined) delete j.network; else j.network = net;
  const r = attempt(() => V.lockFromJson(j));
  check(`lockFromJson refuses a file whose network is ${what} (no default to main)`, !r.ok && /network/.test(r.error), r.ok ? r.value.address : r.error);
}
const l88 = V.generateLock({ level: 88, network: 'regtest' });
const l88Json = V.lockToJson(l88);
const noNet = { ...l88Json }; delete noNet.network;
check('lockFromJson refuses a level-88 file with no network too', !attempt(() => V.lockFromJson(noNet)).ok);
check('lockFromJson still loads a level-88 file on main', attempt(() => V.lockFromJson({ ...l88Json, network: 'main' })).value?.address.startsWith('bc1q'));

// ---------------------------------------------------------------- level label, addressOf, publicInfo
const withLevel = V.lockFromSecrets({ scalars: reg.scalars, key: reg.key, limits: reg.limits, pins: reg.pins, network: 'regtest', level: 88 });
check('lockFromSecrets derives the level from the layout (a caller "level: 88" on a test layout gives null)', withLevel.level === null);
const fromSecrets88 = V.lockFromSecrets({ scalars: l88.scalars, key: l88.key, limits: l88.limits, pins: l88.pins, network: 'regtest' });
check('lockFromSecrets of a level-88 layout gives level 88', fromSecrets88.level === 88);
check('generateLock level "88" (a string) gives level 88', V.generateLock({ level: '88', network: 'regtest' }).level === 88);
for (const bad of ['constructor', '__proto__', 'toString', 81]) {
  const r = attempt(() => V.generateLock({ level: bad }));
  check(`generateLock refuses level ${JSON.stringify(bad)}`, !r.ok && /unknown level/.test(r.error), r.ok ? r.value.address : r.error);
}
check('addressOf always uses the lock\'s own network (a second argument is ignored)',
  V.addressOf(l88, 'main') === l88.address && l88.address.startsWith('bcrt1'));
const pi = V.publicInfo(l88);
check('publicInfo says the lock is one-time', pi.oneTime === true && /once/.test(pi.note));

// ---------------------------------------------------------------- spent_by, JSON errors, script size
const txid = 'aa'.repeat(32);
const back = V.lockToJson(V.lockFromJson({ ...l88Json, spent_by: txid }));
check('spent_by survives lockFromJson -> lockToJson', back.spent_by === txid, String(back.spent_by));
check('a fresh lock has spent_by null', l88Json.spent_by === null);
for (const bad of ['xyz', 'AA'.repeat(32), 5, 'aa'.repeat(31)]) {
  check(`lockFromJson refuses spent_by ${JSON.stringify(bad).slice(0, 12)}`, !attempt(() => V.lockFromJson({ ...l88Json, spent_by: bad })).ok);
}
const secretText = '{"lock":"p2wsh-pins","key":"' + l88Json.key + '",';
const parse = attempt(() => V.lockFromJson(secretText));
check('invalid JSON text gives a fixed message that shows none of the text', !parse.ok && parse.error === 'the lock file is not valid JSON' &&
  !parse.error.includes(l88Json.key.slice(0, 8)), parse.error);
const big = attempt(() => V.generateLock({ network: 'regtest', limits: [30], n: 200, pins: 0 }));
check('a script over 3,600 bytes (limits [30], n 200) is refused', !big.ok && /3,600/.test(big.error), big.ok ? `${big.value.script.length} bytes` : big.error);
const levelSizes = Object.keys(V.LEVELS).map(l => V.generateLock({ level: Number(l), network: 'regtest' }).script.length);
check('every level\'s script is within 3,600 bytes', levelSizes.every(x => x <= 3600), levelSizes.join(', '));
finish('T7 hardening');
