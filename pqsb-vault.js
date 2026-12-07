// pqsb-vault.js - a self-contained generator of PQSB "SegWit with pins" vault locks.
// A JavaScript port of vault creation from Espresso Systems' PQSB reference tool (qsb2 @ 944bc93),
// byte-for-byte compatible with it. No imports, no network, randomness only from
// globalThis.crypto.getRandomValues. Works as a browser ES module and in Node >= 19.
// LICENSE: Harto's code in this file is CC0. The PQSB scheme and its qsb2 reference tool are by Espresso Systems (https://github.com/EspressoSystems/PQSB), made for the community; this is a browser port of their logic, with credit and thanks.
//
// What a vault is: n secret scalars s_j. Each gives a committed signature opening
// (r, s_j) with a fixed public r; the script commits to HASH160 of each opening, plus an
// ordinary public key. The witness script is P2WSH; the address is bech32 (v0).
//
// A lock is one-time: fund its address once, with one output, on the lock's own network only, and never give the
// same secrets an address on another network. On main only the layouts of LEVELS are accepted.
//
// Not constant time (JavaScript BigInt cannot be). Generate keys on a machine you trust. Randomness passes a health
// test before every draw, but a hostile host page can still replace crypto: load this module only from a trusted page.

// ===================================================================== byte helpers

const HEXCHARS = '0123456789abcdef';

export function toHex(bytes) {
  let s = '';
  for (const b of bytes) s += HEXCHARS[b >> 4] + HEXCHARS[b & 15];
  return s;
}

export function fromHex(str) {
  if (typeof str !== 'string' || str.length % 2 || /[^0-9a-fA-F]/.test(str)) throw new Error('not a hex string');
  const out = new Uint8Array(str.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(str.substr(2 * i, 2), 16);
  return out;
}

function joinBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function asBytes(x) {
  if (x instanceof Uint8Array) return x;
  if (typeof x === 'string') return new TextEncoder().encode(x);
  if (Array.isArray(x)) return Uint8Array.from(x);
  throw new Error('expected bytes');
}

function bitLength(v) { return v === 0n ? 0 : v.toString(2).length; }

/** Big-endian bytes of a non-negative BigInt, exactly `len` bytes. */
export function bigToBytes(v, len) {
  if (v < 0n) throw new Error('negative');
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  if (v) throw new Error('number does not fit');
  return out;
}

export function bytesToBig(b) {
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
}

// ===================================================================== SHA-256 (FIPS 180-4)

// Round constants and initial state derived, exactly, from integer roots of the first primes.
function integerRoot(x, k) {               // floor(x ** (1/k)) for BigInt x >= 1
  const K = BigInt(k);
  let y = 1n << BigInt(Math.ceil(bitLength(x) / k));  // an upper bound
  for (;;) {
    const z = ((K - 1n) * y + x / y ** (K - 1n)) / K;
    if (z >= y) return y;
    y = z;
  }
}

function firstPrimes(count) {
  const out = [];
  for (let c = 2; out.length < count; c++) if (out.every(p => c % p)) out.push(c);
  return out;
}

const SHA_K = new Int32Array(64);
const SHA_H0 = new Int32Array(8);
{
  const primes = firstPrimes(64);
  const mask = 0xffffffffn;
  primes.forEach((p, i) => { SHA_K[i] = Number(integerRoot(BigInt(p) << 96n, 3) & mask) | 0; });
  for (let i = 0; i < 8; i++) SHA_H0[i] = Number(integerRoot(BigInt(primes[i]) << 64n, 2) & mask) | 0;
}

function padMessage(msg, bigEndianLength) {
  const len = msg.length;
  const total = Math.ceil((len + 9) / 64) * 64;
  const buf = new Uint8Array(total);
  buf.set(msg);
  buf[len] = 0x80;
  const view = new DataView(buf.buffer);
  const lowBits = (len % 0x20000000) * 8;               // len * 8 mod 2^32
  const highBits = Math.floor(len / 0x20000000);
  if (bigEndianLength) { view.setUint32(total - 8, highBits); view.setUint32(total - 4, lowBits); }
  else { view.setUint32(total - 8, lowBits, true); view.setUint32(total - 4, highBits, true); }
  return view;
}

export function sha256(data) {
  const view = padMessage(asBytes(data), true);
  const st = Int32Array.from(SHA_H0);
  const w = new Int32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < view.byteLength; off += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getInt32(off + 4 * t);
    for (let t = 16; t < 64; t++) {
      const a = w[t - 15], b = w[t - 2];
      const sa = rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3);
      const sb = rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10);
      w[t] = (w[t - 16] + sa + w[t - 7] + sb) | 0;
    }
    let [a, b, c, d, e, f, g, h] = st;
    for (let t = 0; t < 64; t++) {
      const big1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const choose = (e & f) ^ (~e & g);
      const t1 = (h + big1 + choose + SHA_K[t] + w[t]) | 0;
      const big0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const major = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (big0 + major) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setInt32(4 * i, st[i]);
  return out;
}

// ===================================================================== RIPEMD-160

const RMD_WORD_L = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
  1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13];
const RMD_WORD_R = [
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
  6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
  8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11];
const RMD_ROT_L = [
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
  7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
  11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6];
const RMD_ROT_R = [
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
  9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
  15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11];
const RMD_ADD_L = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const RMD_ADD_R = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

function rmdMix(round, x, y, z) {
  switch (round) {
    case 0: return x ^ y ^ z;
    case 1: return (x & y) | (~x & z);
    case 2: return (x | ~y) ^ z;
    case 3: return (x & z) | (y & ~z);
    default: return x ^ (y | ~z);
  }
}

export function ripemd160(data) {
  const view = padMessage(asBytes(data), false);
  const st = Int32Array.from([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]);
  const x = new Int32Array(16);
  const rotl = (v, n) => (v << n) | (v >>> (32 - n));
  for (let off = 0; off < view.byteLength; off += 64) {
    for (let i = 0; i < 16; i++) x[i] = view.getInt32(off + 4 * i, true);
    let [al, bl, cl, dl, el] = st;
    let [ar, br, cr, dr, er] = st;
    for (let j = 0; j < 80; j++) {
      const round = j >> 4;
      let t = (rotl((al + rmdMix(round, bl, cl, dl) + x[RMD_WORD_L[j]] + RMD_ADD_L[round]) | 0, RMD_ROT_L[j]) + el) | 0;
      al = el; el = dl; dl = rotl(cl, 10); cl = bl; bl = t;
      t = (rotl((ar + rmdMix(4 - round, br, cr, dr) + x[RMD_WORD_R[j]] + RMD_ADD_R[round]) | 0, RMD_ROT_R[j]) + er) | 0;
      ar = er; er = dr; dr = rotl(cr, 10); cr = br; br = t;
    }
    const t = (st[1] + cl + dr) | 0;
    st[1] = (st[2] + dl + er) | 0;
    st[2] = (st[3] + el + ar) | 0;
    st[3] = (st[4] + al + br) | 0;
    st[4] = (st[0] + bl + cr) | 0;
    st[0] = t;
  }
  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 5; i++) ov.setInt32(4 * i, st[i], true);
  return out;
}

export function hash160(data) { return ripemd160(sha256(data)); }

// ===================================================================== bech32 (BIP 173), witness v0

const BECH32_ALPHABET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Checksum(values) {
  let acc = 1;
  for (const v of values) {
    const hi = acc >>> 25;
    acc = (((acc & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((hi >>> i) & 1) acc = (acc ^ BECH32_GEN[i]) >>> 0;
  }
  return acc;
}

function regroupBits(bytes, from, to) {   // with zero padding at the end
  const out = [];
  let acc = 0, held = 0;
  const top = (1 << to) - 1;
  for (const b of bytes) {
    acc = ((acc << from) | b) & 0xffffff;
    held += from;
    while (held >= to) { held -= to; out.push((acc >> held) & top); }
  }
  if (held) out.push((acc << (to - held)) & top);
  return out;
}

export const NETWORK_HRP = Object.freeze({ main: 'bc', test: 'tb', signet: 'tb', regtest: 'bcrt' });

/** bech32 address of a version-0 witness program (20 or 32 bytes). */
export function segwitV0Address(hrp, program) {
  if (!/^[a-z0-9]{1,83}$/.test(hrp)) throw new Error('bad hrp');
  if (program.length !== 20 && program.length !== 32) throw new Error('a v0 program has 20 or 32 bytes');
  const data = [0, ...regroupBits(program, 8, 5)];
  const prefix = [];
  for (const ch of hrp) prefix.push(ch.charCodeAt(0) >> 5);
  prefix.push(0);
  for (const ch of hrp) prefix.push(ch.charCodeAt(0) & 31);
  const sum = bech32Checksum([...prefix, ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  let s = hrp + '1';
  for (const d of data) s += BECH32_ALPHABET[d];
  for (let i = 5; i >= 0; i--) s += BECH32_ALPHABET[(sum >>> (5 * i)) & 31];
  return s;
}

// ===================================================================== secp256k1 (k * G only)

export const CURVE = Object.freeze({
  p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn,
  n: 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n,
  gx: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  gy: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
});
const FP = CURVE.p, ORDER = CURVE.n;

function modp(a) { const r = a % FP; return r < 0n ? r + FP : r; }

function invert(a, m) {
  let [x, y] = [((a % m) + m) % m, m];
  let [u, v] = [1n, 0n];
  while (x) {
    const q = y / x;
    [x, y] = [y - q * x, x];
    [u, v] = [v - q * u, u];
  }
  if (y !== 1n) throw new Error('not invertible');
  return ((v % m) + m) % m;
}

// Projective points in Jacobian form [X, Y, Z] = (X/Z^2, Y/Z^3); Z = 0 is the identity.
const IDENTITY = [0n, 1n, 0n];

function jDouble([X, Y, Z]) {
  if (Z === 0n || Y === 0n) return IDENTITY;
  const y2 = modp(Y * Y);
  const s = modp(4n * X * y2);
  const m = modp(3n * X * X);
  const x3 = modp(m * m - 2n * s);
  return [x3, modp(m * (s - x3) - 8n * y2 * y2), modp(2n * Y * Z)];
}

function jAdd(p, q) {
  const [X1, Y1, Z1] = p, [X2, Y2, Z2] = q;
  if (Z1 === 0n) return q;
  if (Z2 === 0n) return p;
  const z1s = modp(Z1 * Z1), z2s = modp(Z2 * Z2);
  const u1 = modp(X1 * z2s), u2 = modp(X2 * z1s);
  const s1 = modp(Y1 * Z2 * z2s), s2 = modp(Y2 * Z1 * z1s);
  const hd = modp(u2 - u1), rd = modp(s2 - s1);
  if (hd === 0n) return rd === 0n ? jDouble(p) : IDENTITY;
  const h2 = modp(hd * hd), h3 = modp(h2 * hd), v = modp(u1 * h2);
  const x3 = modp(rd * rd - h3 - 2n * v);
  return [x3, modp(rd * (v - x3) - s1 * h3), modp(hd * Z1 * Z2)];
}

function toAffine([X, Y, Z]) {
  if (Z === 0n) return null;
  const zi = invert(Z, FP), zi2 = modp(zi * zi);
  return [modp(X * zi2), modp(Y * zi2 * zi)];
}

/** k * G as affine [x, y]; k reduced mod n, must not be 0 mod n. */
export function scalarMulG(k) {
  k = ((BigInt(k) % ORDER) + ORDER) % ORDER;
  if (k === 0n) throw new Error('zero scalar');
  const g = [CURVE.gx, CURVE.gy, 1n];
  let acc = IDENTITY;
  for (let i = bitLength(k) - 1; i >= 0; i--) {
    acc = jDouble(acc);
    if ((k >> BigInt(i)) & 1n) acc = jAdd(acc, g);
  }
  return toAffine(acc);
}

export function compressPoint([x, y]) {
  return joinBytes([Uint8Array.of(y & 1n ? 3 : 2), bigToBytes(x, 32)]);
}

export function isOnCurve([x, y]) { return modp(y * y - x * x * x - 7n) === 0n; }

// ===================================================================== DER signature encoding

function derInteger(v) {
  if (typeof v !== 'bigint' || v < 0n || v >= 1n << 256n) throw new Error('DER integer out of range');
  const raw = bigToBytes(v, Math.max(1, Math.ceil(bitLength(v) / 8)));
  return raw[0] & 0x80 ? joinBytes([Uint8Array.of(0), raw]) : raw;
}

/** Strict DER (r, s) followed by the sighash type byte (default 0x01, ALL). */
export function derSignature(r, s, hashType = 1) {
  const a = derInteger(r), b = derInteger(s);
  const body = joinBytes([Uint8Array.of(2, a.length), a, Uint8Array.of(2, b.length), b]);
  return joinBytes([Uint8Array.of(0x30, body.length), body, Uint8Array.of(hashType)]);
}

// ===================================================================== Bitcoin Script

export const OP = Object.freeze({
  OP_0: 0x00, PUSHDATA1: 0x4c, PUSHDATA2: 0x4d, PUSHDATA4: 0x4e, OP_1: 0x51, OP_16: 0x60,
  DROP: 0x75, TWO_DROP: 0x6d, OVER: 0x78, PICK: 0x79, ROLL: 0x7a, SIZE: 0x82, EQUALVERIFY: 0x88,
  ADD: 0x93, RIPEMD160: 0xa6, HASH160: 0xa9, CODESEPARATOR: 0xab, CHECKSIG: 0xac, CHECKSIGVERIFY: 0xad,
  CHECKMULTISIG: 0xae, CHECKMULTISIGVERIFY: 0xaf,
});

/** Minimal push of a byte string (OP_0, direct, PUSHDATA1, PUSHDATA2; at most 520 bytes). */
export function pushData(data) {
  const len = data.length;
  if (len === 0) return Uint8Array.of(OP.OP_0);
  if (len <= 75) return joinBytes([Uint8Array.of(len), data]);
  if (len <= 255) return joinBytes([Uint8Array.of(OP.PUSHDATA1, len), data]);
  if (len <= 520) return joinBytes([Uint8Array.of(OP.PUSHDATA2, len & 0xff, len >> 8), data]);
  throw new Error('push larger than 520 bytes');
}

/** Minimal little-endian sign-magnitude script number; 0 is the empty string. */
export function encodeScriptNum(value) {
  let v = BigInt(value);
  if (v === 0n) return new Uint8Array(0);
  const negative = v < 0n;
  if (negative) v = -v;
  const out = [];
  while (v) { out.push(Number(v & 0xffn)); v >>= 8n; }
  if (out[out.length - 1] & 0x80) out.push(negative ? 0x80 : 0);
  else if (negative) out[out.length - 1] |= 0x80;
  return Uint8Array.from(out);
}

/** Shortest push of a number: OP_0, OP_1..OP_16, else a data push of its encoding. */
export function pushNum(value) {
  const v = BigInt(value);
  if (v === 0n) return Uint8Array.of(OP.OP_0);
  if (v >= 1n && v <= 16n) return Uint8Array.of(OP.OP_1 + Number(v) - 1);
  return pushData(encodeScriptNum(v));
}

/** [opcode, offset, totalLength] for each element of a script. */
function* scriptElements(script) {
  let i = 0;
  while (i < script.length) {
    const op = script[i];
    let size = 1;
    if (op >= 1 && op <= 75) size += op;
    else if (op === OP.PUSHDATA1) size += 1 + script[i + 1];
    else if (op === OP.PUSHDATA2) size += 2 + (script[i + 1] | (script[i + 2] << 8));
    else if (op === OP.PUSHDATA4) size += 4 + (script[i + 1] | (script[i + 2] << 8) | (script[i + 3] << 16)) + script[i + 4] * 2 ** 24;
    if (i + size > script.length) throw new Error('push runs past the end of the script');
    yield [op, i, size];
    i += size;
  }
}

/** Operations counted toward the 201 limit, as Bitcoin Core counts them (non-push opcodes above OP_16,
 *  plus the key count of CHECKMULTISIG[VERIFY], 20 when it is not given by a small number in front). */
export function countOps(script) {
  let count = 0, smallBefore = null;
  for (const [op] of scriptElements(script)) {
    if (op > OP.OP_16) count++;
    if (op === OP.CHECKMULTISIG || op === OP.CHECKMULTISIGVERIFY) count += smallBefore ?? 20;
    smallBefore = op >= OP.OP_1 && op <= OP.OP_16 ? op - 0x50 : null;
  }
  return count;
}

// ===================================================================== randomness

// The source is crypto.getRandomValues, looked up at each call. A shim that does not fill its argument in place, or
// that gives constant or repeating output, would otherwise silently give publicly derivable secrets (key = 1, fixed
// cells); every draw therefore first passes a continuous health test, and generateLock checks its results.
const RNG_BROKEN = 'randomness source looks broken: refusing to make keys';
const rngRecent = [];                      // the last few 32-byte health-test blocks, as hex

function rngFill(c, buf) {                 // buf is zero-initialised by the caller
  for (let at = 0; at < buf.length; at += 65536) {
    const part = buf.subarray(at, Math.min(buf.length, at + 65536));
    const r = c.getRandomValues(part);
    if (r !== undefined && r !== part) throw new Error(RNG_BROKEN + ' (getRandomValues did not fill its argument in place)');
  }
}

const allSameByte = b => b.every(x => x === b[0]);

function rngHealthCheck(c) {
  const a = new Uint8Array(32), b = new Uint8Array(32);
  rngFill(c, a);
  rngFill(c, b);
  const ha = toHex(a), hb = toHex(b);
  if (allSameByte(a) || allSameByte(b)) throw new Error(RNG_BROKEN + ' (constant output)');
  if (ha === hb || rngRecent.includes(ha) || rngRecent.includes(hb)) throw new Error(RNG_BROKEN + ' (repeated output)');
  let ones = 0;
  for (const x of [...a, ...b]) for (let v = x; v; v &= v - 1) ones++;
  if (ones < 96 || ones > 416) throw new Error(RNG_BROKEN + ' (heavily biased output)');   // 14 sd from 256 of 512 bits
  rngRecent.push(ha, hb);
  while (rngRecent.length > 8) rngRecent.shift();
}

function secureBytes(len) {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== 'function') throw new Error('no crypto.getRandomValues: refusing to make keys');
  rngHealthCheck(c);
  const out = new Uint8Array(len);
  rngFill(c, out);
  if (len >= 16 && allSameByte(out)) throw new Error(RNG_BROKEN + ' (constant output)');
  return out;
}

/** Uniform BigInt in [0, n), by rejection sampling (each try succeeds with probability > 1/2). */
export function randBelow(n) {
  n = BigInt(n);
  if (n <= 0n) throw new Error('randBelow needs n > 0');
  if (n === 1n) return 0n;
  const bits = bitLength(n - 1n);
  const len = Math.ceil(bits / 8);
  const topMask = 0xff >> (8 * len - bits);
  for (let tries = 0; tries < 128; tries++) {          // 128 rejections in a row: probability below 2^-128
    const b = secureBytes(len);
    b[0] &= topMask;
    const v = bytesToBig(b);
    if (v < n) return v;
  }
  throw new Error(RNG_BROKEN + ' (rejection sampling never succeeded)');
}

/** Uniform in-place Fisher-Yates shuffle with secure randomness. */
export function secureShuffle(items) {
  for (let i = items.length - 1; i > 0; i--) {
    const j = Number(randBelow(i + 1));
    [items[i], items[j]] = [items[j], items[i]];
  }
  return items;
}

// ===================================================================== PQSB parameters

/** level -> { limits (length of T per position), n commitments, pins }. */
export const LEVELS = Object.freeze({
  64: Object.freeze({ limits: Object.freeze([58, 59, 59, 59, 59, 59, 59, 59, 59]), n: 79, pins: 4 }),
  72: Object.freeze({ limits: Object.freeze([57, 59, 59, 59, 59, 59, 59, 59, 59]), n: 79, pins: 4 }),
  80: Object.freeze({ limits: Object.freeze([56, 59, 59, 59, 59, 59, 59, 59, 59]), n: 79, pins: 4 }),
  87: Object.freeze({ limits: Object.freeze([55, 59, 59, 59, 59, 59, 59, 59]), n: 88, pins: 6 }),
  88: Object.freeze({ limits: Object.freeze([55, 59, 59, 59, 59, 59, 59, 59, 59]), n: 79, pins: 4 }),
  95: Object.freeze({ limits: Object.freeze([55, 58, 59, 59, 59, 59, 59, 59]), n: 88, pins: 6 }),
});
export const DEFAULT_LEVEL = 88;

/** The public first number of every opening: x((n+1)/2 * G) mod n, 21 bytes in DER. */
export const OPENING_R = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63n;
let selfTested = false;
/** Once per load: known answers for SHA-256, RIPEMD-160, HASH160, bech32 and the opening r. */
function selfTest() {
  if (selfTested) return;
  const fail = what => { throw new Error('self-test failed: ' + what); };
  const kat = [
    [sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'sha256 abc'],
    [sha256('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1', 'sha256 56 bytes'],
    [sha256('abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu'),
      'cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1', 'sha256 two blocks'],
    [ripemd160('abc'), '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc', 'ripemd160 abc'],
    [hash160(Uint8Array.from({ length: 60 }, (_, i) => i)), '17e71a2c48b91361ae176c063c3ea03e82a65f14', 'hash160 60 bytes'],
  ];
  for (const [got, want, what] of kat) if (toHex(got) !== want) fail(what);
  if (segwitV0Address('tb', fromHex('1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262')) !==
    'tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7') fail('bech32 (BIP 173 P2WSH vector)');
  if (scalarMulG((ORDER + 1n) / 2n)[0] % ORDER !== OPENING_R) fail('opening r');
  selfTested = true;
}

/** Largest |u| a short signature T of exactly D bytes may have: 2^(8(D-28)-1) - 1. */
export function windowHalfWidth(D) {
  const b = D - 28;
  if (!Number.isInteger(D) || b < 2) throw new Error('limit below 30 bytes');
  return (1n << BigInt(8 * b - 1)) - 1n;
}

// ===================================================================== the locking script

const AT_POOL = Symbol('commitment');

/** The witness script, built by tracking a symbolic copy of the stack: each PICK/ROLL depth is read off
 *  the model rather than computed by formula. Witness (bottom first): an ordinary signature, then for
 *  position h-1 down to 0: [tag if pinned] T A opening B index. The first `pins` positions are pinned. */
function buildScript(commitments, pubkey, limits, pins) {
  const h = limits.length;
  const stack = ['sig'];
  for (let i = h - 1; i >= 0; i--) {
    if (i < pins) stack.push(`tag${i}`);
    stack.push(`T${i}`, `A${i}`, `open${i}`, `B${i}`, `idx${i}`);
  }
  const parts = [];
  const emit = (...xs) => { for (const x of xs) parts.push(typeof x === 'number' ? Uint8Array.of(x) : x); };
  const depth = name => {
    const at = stack.lastIndexOf(name);
    if (at < 0) throw new Error('internal: ' + name + ' not on the stack');
    return stack.length - 1 - at;
  };
  const rollUp = name => {                      // num(depth) OP_ROLL: the item moves to the top
    emit(pushNum(depth(name)), OP.ROLL);
    stack.splice(stack.lastIndexOf(name), 1);
    stack.push(name);
  };
  const takeFromPool = label => {               // OP_ROLL on the index at the top: a commitment comes up
    emit(OP.ROLL);
    stack.pop();
    stack.splice(stack.indexOf(AT_POOL), 1);
    stack.push(label);
  };

  for (let j = commitments.length - 1; j >= 0; j--) { emit(pushData(commitments[j])); stack.push(AT_POOL); }

  for (let i = 0; i < h; i++) {
    const pinned = i < pins;
    if (pinned) { emit(pushNum(depth(`idx${i}`)), OP.PICK); stack.push('idx-copy'); }
    else rollUp(`idx${i}`);
    takeFromPool('com');
    emit(pushNum(depth(`open${i}`)), OP.PICK, OP.HASH160, OP.EQUALVERIFY);
    stack.pop();                                 // the commitment and the hashed copy are consumed
    if (pinned) {
      rollUp(`idx${i}`);
      if (i > 0) emit(pushNum(i), OP.ADD);       // the entry i places further down the pool
      takeFromPool('pin');
      rollUp(`tag${i}`);
      emit(OP.RIPEMD160, OP.EQUALVERIFY);
      stack.pop(); stack.pop();
    }
  }
  const left = stack.filter(x => x === AT_POOL).length;
  for (let i = 0; i < left >> 1; i++) emit(OP.TWO_DROP);
  if (left & 1) emit(OP.DROP);

  for (let i = 0; i < h; i++) {
    emit(OP.OVER, pushNum(3), OP.PICK, OP.CHECKSIGVERIFY);
    emit(pushNum(3), OP.PICK, OP.SIZE, pushNum(limits[i]), OP.EQUALVERIFY, OP.OVER, OP.CHECKSIGVERIFY);
    emit(OP.CODESEPARATOR, OP.CHECKSIGVERIFY, OP.CHECKSIGVERIFY);
  }
  emit(pushData(pubkey), OP.CHECKSIG);
  return joinBytes(parts);
}

// ===================================================================== locks

function checkLayout(limits, n, pins) {
  if (!Array.isArray(limits) || limits.length < 1) throw new Error('limits: a non-empty list');
  for (const D of limits) if (!Number.isInteger(D) || D < 30 || D > 73) throw new Error('each limit between 30 and 73');
  if (!Number.isInteger(n) || n < 1) throw new Error('n: a positive integer');
  if (!Number.isInteger(pins) || pins < 0 || pins > limits.length) throw new Error('pins: 0 to the number of positions');
  if (n < limits.length + pins) throw new Error('too few commitments for the positions and pins');
}

function checkNetwork(network) {
  if (!Object.prototype.hasOwnProperty.call(NETWORK_HRP, network)) throw new Error('network: main, test, signet or regtest');
}

function cellLayout(limits, n) {
  const L = windowHalfWidth(Math.max(...limits));
  const lo = L + 1n, hi = (ORDER - 1n) / 2n - L;
  const width = (hi - lo + 1n) / BigInt(n);
  const spread = width - 2n * L - 1n;
  return { L, lo, width, spread };
}

/** The setup rules: every s in (L, (n-1)/2], all commitments distinct, the 2n values {s, n - s}
 *  pairwise more than 2L apart around the circle, at most 201 counted operations. */
function verifySetup(lock) {
  const L = windowHalfWidth(Math.max(...lock.limits));
  const half = (ORDER - 1n) / 2n;
  for (const s of lock.scalars) if (!(s > L && s <= half)) throw new Error('a scalar outside L < s <= (n-1)/2');
  if (new Set(lock.commitments.map(toHex)).size !== lock.commitments.length) throw new Error('two commitments are the same');
  const signed = [];
  for (const s of lock.scalars) signed.push(s, ORDER - s);
  signed.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  let minGap = signed[0] + ORDER - signed[signed.length - 1];
  for (let i = 1; i < signed.length; i++) if (signed[i] - signed[i - 1] < minGap) minGap = signed[i] - signed[i - 1];
  if (minGap <= 2n * L) throw new Error('two acceptance windows overlap');
  if (lock.ops > 201) throw new Error('more than 201 operations');
  if (lock.script.length > 3600) throw new Error('script over 3,600 bytes (the standard P2WSH limit)');
}

function toScalar(v) {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'string' && /^(0x)?[0-9a-fA-F]{1,64}$/.test(v)) return BigInt(v.startsWith('0x') ? v : '0x' + v);
  if (Number.isSafeInteger(v) && v >= 0) return BigInt(v);
  throw new Error('a scalar: BigInt or hex string');
}

function levelOfLayout(limits, n, pins) {
  for (const [bits, v] of Object.entries(LEVELS)) {
    if (v.n === n && v.pins === pins && v.limits.length === limits.length && v.limits.every((D, i) => D === limits[i])) return Number(bits);
  }
  return null;
}

/** On main only the layouts of LEVELS are allowed; custom layouts (much weaker) are for test networks. */
function checkMainLayout(network, limits, n, pins) {
  if (network === 'main' && levelOfLayout(limits, n, pins) === null)
    throw new Error('on main only the layouts of LEVELS are allowed: custom limits/n/pins are for test networks');
}

function checkSpentBy(v) {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'string' || !/^[0-9a-f]{64}$/.test(v)) throw new Error('spent_by: null or a txid of 64 hex digits');
  return v;
}

/** A lock from given secrets (deterministic). scalars: BigInt or hex; key: BigInt or hex. The level is derived from
 *  the layout (null for a custom layout, which is refused on main). */
export function lockFromSecrets({ scalars, key, limits, pins, network = 'main', spentBy = null }) {
  checkNetwork(network);
  if (!Array.isArray(scalars)) throw new Error('scalars: a list');
  const s = scalars.map(toScalar);
  limits = Array.from(limits);
  checkLayout(limits, s.length, pins);
  checkMainLayout(network, limits, s.length, pins);
  const k = toScalar(key);
  if (k < 1n || k >= ORDER) throw new Error('key outside 1..n-1');
  selfTest();
  const openings = s.map(x => derSignature(OPENING_R, x, 1));
  const commitments = openings.map(hash160);
  const point = scalarMulG(k);
  if (!(point[0] < FP && point[1] < FP && isOnCurve(point))) throw new Error('self-test failed: public key not on the curve');
  const pubkey = compressPoint(point);
  const script = buildScript(commitments, pubkey, limits, pins);
  const lock = {
    kind: 'p2wsh-pins', network, level: levelOfLayout(limits, s.length, pins), limits, pins, n: s.length, h: limits.length,
    scalars: s, key: k, openings, commitments, pubkey, script,
    scriptHash: sha256(script), ops: countOps(script), spentBy: checkSpentBy(spentBy),
  };
  verifySetup(lock);
  lock.address = addressOf(lock);
  return lock;
}

/** A fresh lock. Defaults to level 88 on mainnet; limits/n/pins override the level's layout (test networks only). */
export function generateLock({ level = DEFAULT_LEVEL, network = 'main', limits, n, pins } = {}) {
  checkNetwork(network);
  const lvl = Number(level);
  const base = Object.prototype.hasOwnProperty.call(LEVELS, lvl) ? LEVELS[lvl] : null;
  if (!base && (limits === undefined || n === undefined || pins === undefined)) throw new Error('unknown level ' + level);
  limits = Array.from(limits ?? base.limits);
  n = n ?? base.n;
  pins = pins ?? base.pins;
  checkLayout(limits, n, pins);
  checkMainLayout(network, limits, n, pins);
  const { lo, width, spread } = cellLayout(limits, n);
  if (spread < 1n << 200n) throw new Error('cells too narrow: fewer than 2^200 values per scalar');
  const cells = secureShuffle(Array.from({ length: n }, (_, i) => BigInt(i)));
  const offsets = cells.map(() => randBelow(spread));
  const scalars = cells.map((c, j) => lo + c * width + offsets[j]);
  const key = 1n + randBelow(ORDER - 1n);
  // Post-conditions that a working source fails with negligible probability (each below 2^-90).
  if (key < 1n << 128n) throw new Error(RNG_BROKEN + ' (key below 2^128)');
  if (offsets.some(o => o < 1n << 100n) || new Set(offsets.map(String)).size !== n) throw new Error(RNG_BROKEN + ' (scalar offsets)');
  if (n >= 35 && cells.every((c, i) => c === BigInt(i))) throw new Error(RNG_BROKEN + ' (cells not shuffled)');
  return lockFromSecrets({ scalars, key, limits, pins, network });
}

/** The P2WSH address of a lock, on the lock's own network (bc / tb / bcrt). A lock is funded once, with one
 *  output, on that one network: its secrets are never reused on another network. */
export function addressOf(lock) {
  checkNetwork(lock.network);
  return segwitV0Address(NETWORK_HRP[lock.network], sha256(lock.script));
}

/** The scriptPubKey a funding output pays: OP_0 <sha256(script)>. */
export function scriptPubKeyOf(lock) { return joinBytes([Uint8Array.of(0, 32), sha256(lock.script)]); }

const hex64 = v => v.toString(16).padStart(64, '0');

/** The lock file, in the same shape as the reference tool's p2wsh-pins JSON. Contains the secrets. */
export function lockToJson(lock) {
  return {
    lock: 'p2wsh-pins',
    network: lock.network,
    limits: [...lock.limits],
    pins: lock.pins,
    scalars: lock.scalars.map(hex64),
    key: hex64(lock.key),
    script: toHex(lock.script),
    spent_by: lock.spentBy ?? null,
  };
}

/** Rebuild a lock from its JSON and refuse it unless the secrets give exactly the stored script. The file must name
 *  its network (no default), and a custom layout is refused on main. spent_by is kept. */
export function lockFromJson(obj) {
  if (typeof obj === 'string') {
    try { obj = JSON.parse(obj); } catch { throw new Error('the lock file is not valid JSON'); }
  }
  if (!obj || typeof obj !== 'object') throw new Error('not a p2wsh-pins lock file');
  if (obj.lock !== 'p2wsh-pins') throw new Error('not a p2wsh-pins lock file');
  if (typeof obj.network !== 'string') throw new Error('the lock file names no network');
  const lock = lockFromSecrets({ scalars: obj.scalars, key: obj.key, limits: obj.limits, pins: obj.pins, network: obj.network,
    spentBy: obj.spent_by });
  if (toHex(lock.script) !== obj.script) throw new Error('the secrets do not give the script of this file');
  return lock;
}

/** Public parts only (safe to show): address, script, commitments, pubkey. */
export function publicInfo(lock) {
  return {
    oneTime: true, note: 'fund this address once, with one output, on this network only; never reuse the lock elsewhere',
    network: lock.network, level: lock.level, address: lock.address, limits: [...lock.limits], n: lock.n,
    pins: lock.pins, ops: lock.ops, scriptBytes: lock.script.length, script: toHex(lock.script),
    witnessScriptHash: toHex(lock.scriptHash), pubkey: toHex(lock.pubkey), commitments: lock.commitments.map(toHex),
  };
}

export { sameBytes as bytesEqual };
