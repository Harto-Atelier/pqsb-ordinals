// Primitive checks for pqsb-vault.js: known vectors, then cross-checks against Python's hashlib
// (and, for script/DER/EC encodings, against the reference qsb2 package when QSB2_REPO points at it).
// Run: node test/primitives.test.mjs
import { spawnSync } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import * as V from '../pqsb-vault.js';

const { toHex, fromHex } = V;
const QSB2_REPO = process.env.QSB2_REPO ||
  new URL('../third_party/PQSB/pqai-btc-everything/implementation-app', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');

let failed = 0, passed = 0;
function check(name, ok, detail = '') {
  if (ok) passed++; else failed++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${!ok && detail ? '   ' + detail : ''}`);
}
const eq = (name, got, want) => check(name, got === want, `got ${got}, want ${want}`);
const throws = (fn) => { try { fn(); return false; } catch { return true; } };

// Python, isolated (-I), no bytecode written (-B), run from this test folder; reads JSON on stdin.
function python(code, input) {
  const r = spawnSync('python', ['-I', '-B', '-c', code], {
    input: JSON.stringify(input), encoding: 'utf8', cwd: new URL('.', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'),
    maxBuffer: 1 << 28,
  });
  if (r.status !== 0) throw new Error('python failed: ' + (r.stderr || r.error));
  return JSON.parse(r.stdout);
}

// ---------------------------------------------------------------- known vectors
eq('sha256("")', toHex(V.sha256('')), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
eq('sha256("abc")', toHex(V.sha256('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
eq('sha256(448-bit message)', toHex(V.sha256('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')),
  '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
eq('sha256(1,000,000 x "a")', toHex(V.sha256(new Uint8Array(1e6).fill(0x61))),
  'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
eq('ripemd160("")', toHex(V.ripemd160('')), '9c1185a5c5e9fc54612808977ee8f548b2258d31');
eq('ripemd160("abc")', toHex(V.ripemd160('abc')), '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc');
eq('ripemd160("a..z")', toHex(V.ripemd160('abcdefghijklmnopqrstuvwxyz')), 'f71c27109c692c1b56bbdceb5b9d2865b3708dbc');
eq('ripemd160("message digest")', toHex(V.ripemd160('message digest')), '5d0689ef49d2fae572b881b123a85ffa21595f36');
eq('ripemd160(8 x "1234567890")', toHex(V.ripemd160('1234567890'.repeat(8))), '9b752e45573d4b39f4dbd3323cab82bf63326bfb');

// BIP 173 P2WSH vectors (same 32-byte program on testnet and mainnet)
const prog = fromHex('1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262');
eq('bech32 BIP173 P2WSH tb', V.segwitV0Address('tb', prog), 'tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7');
eq('bech32 BIP173 P2WSH bc', V.segwitV0Address('bc', prog), 'bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3');
eq('bech32 BIP173 P2WPKH bc', V.segwitV0Address('bc', fromHex('751e76e8199196d454941c45d1b3a323f1433bd6')),
  'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
eq('bech32 BIP173 P2WSH tb (000000c4...)', V.segwitV0Address('tb', fromHex('000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433')),
  'tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy');

// secp256k1
eq('1*G compressed', toHex(V.compressPoint(V.scalarMulG(1n))), '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
eq('2*G compressed', toHex(V.compressPoint(V.scalarMulG(2n))), '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5');
eq('3*G compressed', toHex(V.compressPoint(V.scalarMulG(3n))), '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9');
eq('(n-1)*G = -G', toHex(V.compressPoint(V.scalarMulG(V.CURVE.n - 1n))), '0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
check('G on the curve', V.isOnCurve([V.CURVE.gx, V.CURVE.gy]));
check('n*G rejected (identity)', throws(() => V.scalarMulG(V.CURVE.n)));
eq('opening r = x((n+1)/2 G) mod n', V.scalarMulG((V.CURVE.n + 1n) / 2n)[0] % V.CURVE.n, V.OPENING_R);

// DER with hash type
eq('DER (1,1)', toHex(V.derSignature(1n, 1n)), '300602010102010101');
eq('DER (0,0)', toHex(V.derSignature(0n, 0n)), '300602010002010001');
eq('DER high bit gets 0x00 (0x80, 0x7f)', toHex(V.derSignature(0x80n, 0x7fn)), '30070202008002017f01');
eq('DER 0xff and 0x0100', toHex(V.derSignature(0xffn, 0x100n)), '3008020200ff0202010001');
eq('DER 32-byte high-bit r is 33 bytes, type 0x02',
  toHex(V.derSignature((1n << 255n) + 5n, 1n, 2)),
  '302602210080' + '00'.repeat(30) + '05' + '02010102');
eq('DER of opening r: 21-byte r', V.derSignature(V.OPENING_R, 1n).length, 2 + 2 + 21 + 3 + 1);
check('DER refuses negative / >256-bit', throws(() => V.derSignature(-1n, 1n)) && throws(() => V.derSignature(1n << 256n, 1n)));

// script numbers and pushes
eq('num(0)', toHex(V.pushNum(0)), '00');
eq('num(1)', toHex(V.pushNum(1)), '51');
eq('num(16)', toHex(V.pushNum(16)), '60');
eq('num(17)', toHex(V.pushNum(17)), '0111');
eq('num(127)', toHex(V.pushNum(127)), '017f');
eq('num(128)', toHex(V.pushNum(128)), '028000');
eq('num(255)', toHex(V.pushNum(255)), '02ff00');
eq('num(-1)', toHex(V.pushNum(-1)), '0181');
eq('num(-128)', toHex(V.pushNum(-128)), '028080');
eq('push 75 bytes', toHex(V.pushData(new Uint8Array(75))).slice(0, 2), '4b');
eq('push 76 bytes', toHex(V.pushData(new Uint8Array(76))).slice(0, 4), '4c4c');
eq('push 256 bytes', toHex(V.pushData(new Uint8Array(256))).slice(0, 6), '4d0001');
check('push 521 bytes refused', throws(() => V.pushData(new Uint8Array(521))));
eq('countOps CHECKMULTISIG with 2', V.countOps(fromHex('5252ae')), 3);
eq('countOps bare CHECKMULTISIG', V.countOps(fromHex('ae')), 21);
eq('countOps skips push data', V.countOps(fromHex('03acacac75')), 1);

// randomness
{
  const counts = [0, 0, 0];
  for (let i = 0; i < 30000; i++) counts[Number(V.randBelow(3n))]++;
  check('randBelow(3) roughly uniform', counts.every(c => Math.abs(c - 10000) < 600), counts.join(','));
  let inRange = true;
  for (let i = 0; i < 2000; i++) { const v = V.randBelow(V.CURVE.n); if (v < 0n || v >= V.CURVE.n) inRange = false; }
  check('randBelow(n) in range', inRange);
  const perms = new Map();
  for (let i = 0; i < 24000; i++) { const k = V.secureShuffle([0, 1, 2, 3]).join(''); perms.set(k, (perms.get(k) || 0) + 1); }
  check('shuffle of 4: all 24 orders, roughly uniform', perms.size === 24 && [...perms.values()].every(c => Math.abs(c - 1000) < 200));
}

// ---------------------------------------------------------------- against Python hashlib (200 random inputs)
{
  const inputs = [];
  for (let i = 0; i < 200; i++) inputs.push(randomBytes(i < 130 ? i : randomInt(130, 3000)).toString('hex'));
  const py = python(`
import hashlib, json, sys
out = []
for h in json.load(sys.stdin):
    b = bytes.fromhex(h)
    s = hashlib.sha256(b).digest()
    out.append([s.hex(), hashlib.new('ripemd160', b).hexdigest(), hashlib.new('ripemd160', s).hexdigest()])
print(json.dumps(out))`, inputs);
  let bad = 0;
  inputs.forEach((h, i) => {
    const b = fromHex(h);
    if (toHex(V.sha256(b)) !== py[i][0] || toHex(V.ripemd160(b)) !== py[i][1] || toHex(V.hash160(b)) !== py[i][2]) bad++;
  });
  check('sha256 / ripemd160 / hash160 = hashlib on 200 random inputs (0..2999 bytes)', bad === 0, `${bad} mismatches`);
}

// ---------------------------------------------------------------- against the reference qsb2 package
{
  const scalars = [], nums = [], datas = [];
  for (let i = 0; i < 100; i++) {
    scalars.push(BigInt('0x' + randomBytes(32).toString('hex')) % (V.CURVE.n - 1n) + 1n);
    nums.push(i < 40 ? i - 20 : randomInt(-70000, 70000));
    datas.push(randomBytes(i < 50 ? i * 7 : randomInt(0, 521)).toString('hex'));
  }
  const small = [1n, 2n, 0x7fn, 0x80n, 0xffn, 0x100n, 0x8000n, (1n << 255n), V.CURVE.n - 1n];
  const all = [...small, ...scalars];
  const progs = Array.from({ length: 40 }, (_, i) => randomBytes(i % 4 ? 32 : 20).toString('hex'));
  const py = python(`
import json, sys
sys.dont_write_bytecode = True
sys.path.insert(0, ${JSON.stringify(QSB2_REPO)})
from qsb2 import ecc, script, tx
d = json.load(sys.stdin)
ks = [int(x, 16) for x in d['k']]
out = dict(
  pub=[ecc.compress(ecc.mul(k)).hex() for k in ks],
  der=[ecc.der(ecc.N - k, k).hex() for k in ks],
  num=[script.num(v).hex() for v in d['nums']],
  enc=[script.encode_num(v).hex() for v in d['nums']],
  push=[script.push(bytes.fromhex(h)).hex() for h in d['datas']],
  addr=[tx.segwit_address(net, 0, bytes.fromhex(h)) for net in ('main', 'test', 'regtest') for h in d['progs']],
)
print(json.dumps(out))`, {
    k: all.map(v => v.toString(16)), nums, datas,
    progs,
  });
  let bad = 0;
  all.forEach((k, i) => {
    if (toHex(V.compressPoint(V.scalarMulG(k))) !== py.pub[i]) bad++;
    if (toHex(V.derSignature(V.CURVE.n - k, k)) !== py.der[i]) bad++;
  });
  check(`k*G and DER = qsb2 ecc on ${all.length} scalars`, bad === 0, `${bad} mismatches`);
  bad = 0;
  nums.forEach((v, i) => { if (toHex(V.pushNum(v)) !== py.num[i] || toHex(V.encodeScriptNum(v)) !== py.enc[i]) bad++; });
  datas.forEach((h, i) => { if (toHex(V.pushData(fromHex(h))) !== py.push[i]) bad++; });
  check('num / encode_num / push = qsb2 script on 100+100 values', bad === 0, `${bad} mismatches`);
  bad = 0;
  ['bc', 'tb', 'bcrt'].forEach((hrp, n) => progs.forEach((h, i) => {
    if (V.segwitV0Address(hrp, fromHex(h)) !== py.addr[n * progs.length + i]) bad++;
  }));
  check(`bech32 v0 = qsb2 tx.segwit_address on ${3 * progs.length} programs (bc/tb/bcrt)`, bad === 0, `${bad} mismatches`);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
