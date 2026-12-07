// T2 cross-check, both ways, byte for byte:
//  forward: 216 JS locks -> their scalars+key into qsb2 PinLock(scalars, key, limits, k): script, commitments,
//           openings, pubkey, address identical;
//  reverse: 216 qsb2 locks (PinLock.level) -> their secrets into JS lockFromSecrets: identical outputs, and the JS
//           lockToJson equals qsb2 to_json, and JS lockFromJson accepts qsb2's file.
import * as V from '../pqsb-vault.js';
import { check, finish, python } from './lib.mjs';

console.log('T2: JS <-> qsb2 cross-check from the same secrets');
const NETS = ['main', 'test', 'signet', 'regtest'];
const LEVELS = Object.keys(V.LEVELS).map(Number);
const TEST_LAYOUT = { limits: Array(9).fill(59), n: 79, pins: 4 };
const js = [];
for (let i = 0; i < 204; i++) js.push(V.generateLock({ level: LEVELS[i % LEVELS.length], network: NETS[i % NETS.length] }));
for (let i = 0; i < 12; i++) js.push(V.generateLock({ network: NETS[1 + (i % 3)], ...TEST_LAYOUT }));
const REV = 204, REV_TEST = 12;

const t0 = Date.now();
const got = python('t2_cross.py', {
  forward: js.map(lk => { const j = V.lockToJson(lk); return { scalars: j.scalars, key: j.key, limits: j.limits, pins: j.pins, network: j.network }; }),
  reverse: { count: REV, test: REV_TEST },
});
console.log(`  (qsb2 side took ${((Date.now() - t0) / 1000).toFixed(1)} s)`);

const hexes = a => a.map(V.toHex);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const diffs = { script: 0, coms: 0, openings: 0, pub: 0, address: 0, ops: 0, error: 0 };
js.forEach((lk, i) => {
  const g = got.forward[i];
  if (!g.ok) { diffs.error++; console.log('   qsb2 refused JS secrets:', g.error); return; }
  if (g.script !== V.toHex(lk.script)) diffs.script++;
  if (!same(g.coms, hexes(lk.commitments))) diffs.coms++;
  if (!same(g.openings, hexes(lk.openings))) diffs.openings++;
  if (g.pub !== V.toHex(lk.pubkey)) diffs.pub++;
  if (g.address !== lk.address) diffs.address++;
  if (g.ops !== lk.ops) diffs.ops++;
});
check(`forward: ${js.length} JS locks rebuilt by qsb2 PinLock: identical script, commitments, openings, pubkey, address, ops`,
  Object.values(diffs).every(x => x === 0), JSON.stringify(diffs));

const rd = { script: 0, coms: 0, openings: 0, pub: 0, address: 0, ops: 0, json: 0, fromJson: 0, level: 0, error: 0, scriptPubKey: 0 };
let mainTest = 0, mainTestRefused = 0;
for (const g of got.reverse) {
  let lk;
  if (g.level === null && g.network === 'main') {      // qsb2 labels a test layout main; the JS refuses it on main
    mainTest++;
    let a = false, b = false;
    try { V.lockFromSecrets({ scalars: g.json.scalars, key: g.json.key, limits: g.json.limits, pins: g.json.pins, network: 'main' }); } catch (e) { a = /only the layouts of LEVELS/.test(e.message); }
    try { V.lockFromJson(JSON.stringify(g.json)); } catch (e) { b = /only the layouts of LEVELS/.test(e.message); }
    mainTestRefused += a && b;
    continue;
  }
  try {
    lk = V.lockFromSecrets({ scalars: g.json.scalars, key: g.json.key, limits: g.json.limits, pins: g.json.pins, network: g.network });
  } catch (e) { rd.error++; console.log('   JS refused qsb2 secrets:', e.message); continue; }
  if (V.toHex(lk.script) !== g.script) rd.script++;
  if (!same(hexes(lk.commitments), g.coms)) rd.coms++;
  if (!same(hexes(lk.openings), g.openings)) rd.openings++;
  if (V.toHex(lk.pubkey) !== g.pub) rd.pub++;
  if (lk.address !== g.address || V.addressOf(lk) !== g.address) rd.address++;
  if (lk.ops !== g.ops) rd.ops++;
  if (lk.level !== g.level) rd.level++;
  if (V.toHex(V.scriptPubKeyOf(lk)) !== '0020' + V.toHex(V.sha256(V.fromHex(g.script)))) rd.scriptPubKey++;
  if (!same(V.lockToJson(lk), g.json)) rd.json++;
  try { const back = V.lockFromJson(JSON.stringify(g.json)); if (back.address !== g.address) rd.fromJson++; } catch { rd.fromJson++; }
}
check(`reverse: ${got.reverse.length} qsb2 locks (${REV} over the 6 levels, ${REV_TEST} test layout) rebuilt by JS lockFromSecrets: identical (test layouts on main: see below)`,
  Object.values(rd).every(x => x === 0), JSON.stringify(rd));
check('reverse: JS lockToJson(lock) is key-for-key equal to qsb2 to_json(lock)', rd.json === 0);
check(`reverse: the ${mainTest} qsb2 test-layout locks labelled main are refused by JS lockFromSecrets and lockFromJson`,
  mainTest > 0 && mainTestRefused === mainTest, `${mainTestRefused} of ${mainTest} refused`);
check('reverse: JS lockFromJson accepts every qsb2 file of a level, and every test-network file', rd.fromJson === 0);

// The scalar formats lockFromSecrets accepts give one lock: BigInt, hex, 0x-hex.
const g0 = got.reverse[0].json;
const viaBig = V.lockFromSecrets({ scalars: g0.scalars.map(x => BigInt('0x' + x)), key: BigInt('0x' + g0.key), limits: g0.limits, pins: g0.pins });
const via0x = V.lockFromSecrets({ scalars: g0.scalars.map(x => '0x' + x), key: '0x' + g0.key, limits: g0.limits, pins: g0.pins });
check('scalars as BigInt, hex and 0x-hex give the same script', V.toHex(viaBig.script) === g0.script && V.toHex(via0x.script) === g0.script);
const pi = V.publicInfo(viaBig);
check('publicInfo has no secret fields', !('scalars' in pi) && !('key' in pi) && !JSON.stringify(pi).includes(g0.key) &&
  !g0.scalars.some(s => JSON.stringify(pi).includes(s)));
finish('T2 cross-check');
