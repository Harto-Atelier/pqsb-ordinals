// pqsb-unlock.js - the spend ("Unlock") of a PQSB p2wsh-pins vault, in the browser or in Node.
// Builds the same transaction, byte for byte, as `node unlock.mjs` (qsb2 `p2wsh spend` with the solver, qsb2 @ 944bc93):
// version 2, one input (the vault's output, sequence 0x80000000 | seq), one output, the locktime found by the search,
// and the witness of p2wsh_pins.PinLock.witness. The search runs in the order of qsb2/solver.py and its solver:
// sequence numbers from 1 in runs of `group`, locktimes from 500,000,000 up; the first locktime that the solver's
// kernel takes (every position an opening, none twice) is checked as qsb2 checks it (pins, arrangements, keys); if it
// fails, the rest of that run is skipped, as qsb2 does.
// LICENSE: Harto's code in this file is CC0. The PQSB scheme and its qsb2 reference tool are by Espresso Systems (https://github.com/EspressoSystems/PQSB), made for the community; this is a browser port of their logic, with credit and thanks.
//
// Everything runs on this machine: keys and signatures in plain BigInt JavaScript, the search in this page's own GPU
// context or CPU workers (which see digest states and the top 64 bits of the signed scalars). Nothing goes to a server.
import { sha256, toHex, fromHex, bigToBytes, bytesToBig, scalarMulG, compressPoint, derSignature, encodeScriptNum,
  CURVE, OPENING_R, windowHalfWidth, NETWORK_HRP, lockFromJson } from '../../pqsb-vault.js';

export { lockFromJson, toHex, fromHex };

const N = CURVE.n;
const HALF = (N + 1n) / 2n;                       // k = (q + 1) / 2, the opening's nonce; 1/k = 2
export const LOCKTIME_START = 500_000_000, LOCKTIME_COUNT = 2 ** 29;
export const SEQ_NO_RELATIVE = 0x80000000;
export const VSIZE_MAX = 1080;                    // unlock.mjs: fee = ceil(rate * 1080)
export const DUST = 330;                          // unlock.mjs / qsb2: an output under 330 sats is refused
const KEPT = { '79,9,4': 0.952, '88,8,6': 0.947 };
const JOBS_A_RUN = 32;

const mod = a => { const r = a % N; return r < 0n ? r + N : r; };
function inv(a) {
  let [x, y, u, v] = [mod(a), N, 1n, 0n];
  while (x) { const q = y / x; [x, y] = [y - q * x, x]; [u, v] = [v - q * u, u]; }
  if (y !== 1n) throw new Error('not invertible');
  return mod(v);
}
const RINV = inv(OPENING_R);
const cat = parts => { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let at = 0; for (const p of parts) { o.set(p, at); at += p.length; } return o; };
const u32le = v => Uint8Array.of(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255);
const u64le = v => { const b = new Uint8Array(8); let x = BigInt(v); for (let i = 0; i < 8; i++) { b[i] = Number(x & 255n); x >>= 8n; } return b; };
function varint(n) {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 255, n >> 8);
  return cat([Uint8Array.of(0xfe), u32le(n)]);
}
const sha256d = b => sha256(sha256(b));

// ===================================================================== addresses

const B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(values) {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= G[i];
  }
  return chk >>> 0;
}

/** A segwit address (bech32 for v0, bech32m for v1+). For tests and display. */
export function encodeAddress(network, version, program) {
  const hrp = NETWORK_HRP[network];
  const data = [version];
  let acc = 0, bits = 0;
  for (const b of program) { acc = (acc << 8) | b; bits += 8; while (bits >= 5) { bits -= 5; data.push((acc >> bits) & 31); } }
  if (bits) data.push((acc << (5 - bits)) & 31);
  const expand = [...hrp].map(c => c.charCodeAt(0) >> 5).concat([0], [...hrp].map(c => c.charCodeAt(0) & 31));
  const m = polymod(expand.concat(data, [0, 0, 0, 0, 0, 0])) ^ (version === 0 ? 1 : 0x2bc830a3);
  let s = hrp + '1';
  for (const d of data) s += B32[d];
  for (let i = 0; i < 6; i++) s += B32[(m >>> (5 * (5 - i))) & 31];
  return s;
}

/** The scriptPubKey of a segwit address on `network` (bech32 for v0, bech32m for v1+), or an Error's message. */
export function decodeAddress(addr, network) {
  if (typeof addr !== 'string') throw new Error('no address');
  addr = addr.trim();
  if (addr !== addr.toLowerCase() && addr !== addr.toUpperCase()) throw new Error('mixed case');
  const low = addr.toLowerCase();
  const sep = low.lastIndexOf('1');
  const hrp = low.slice(0, sep);
  if (sep < 1 || low.length > 90) throw new Error('not a bech32 address');
  if (hrp !== NETWORK_HRP[network]) throw new Error(`not an address of ${network} (it should start with ${NETWORK_HRP[network]}1)`);
  const data = [];
  for (const c of low.slice(sep + 1)) { const v = B32.indexOf(c); if (v < 0) throw new Error('bad character'); data.push(v); }
  if (data.length < 7) throw new Error('too short');
  const expand = [...hrp].map(c => c.charCodeAt(0) >> 5).concat([0], [...hrp].map(c => c.charCodeAt(0) & 31));
  const c = polymod(expand.concat(data));
  const version = data[0];
  if (version > 16) throw new Error('bad witness version');
  if (c !== (version === 0 ? 1 : 0x2bc830a3)) throw new Error('bad checksum (a typo?)');
  let acc = 0, bits = 0; const prog = [];
  for (const v of data.slice(1, -6)) { acc = (acc << 5) | v; bits += 5; if (bits >= 8) { bits -= 8; prog.push((acc >> bits) & 255); } }
  if (bits >= 5 || (acc << (8 - bits)) & 255) throw new Error('bad padding');
  if (prog.length < 2 || prog.length > 40 || (version === 0 && prog.length !== 20 && prog.length !== 32)) throw new Error('bad program');
  if (version === 1 && prog.length !== 32) throw new Error('a Taproot address has a 32-byte program');
  const spk = cat([Uint8Array.of(version ? 0x50 + version : 0, prog.length), Uint8Array.from(prog)]);
  return { version, program: Uint8Array.from(prog), spk, kind: version === 1 ? 'taproot' : version === 0 && prog.length === 32 ? 'p2wsh' : version === 0 ? 'p2wpkh' : 'other' };
}

// ===================================================================== transactions

export function makeTx(txid, vout, value, spk) {
  if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error('txid: 64 hex digits');
  return { version: 2, locktime: 0, inputs: [{ txid, vout, sequence: 0xffffffff, witness: [] }], outputs: [{ value, spk }] };
}
const outpointBytes = i => cat([fromHex(i.txid).reverse(), u32le(i.vout)]);
const outputsBytes = tx => cat(tx.outputs.flatMap(o => [u64le(o.value), varint(o.spk.length), o.spk]));

export function serializeTx(tx, withWitness = true) {
  const wit = withWitness && tx.inputs.some(i => i.witness.length);
  const parts = [u32le(tx.version), wit ? Uint8Array.of(0, 1) : new Uint8Array(0), varint(tx.inputs.length)];
  for (const i of tx.inputs) parts.push(outpointBytes(i), Uint8Array.of(0), u32le(i.sequence));
  parts.push(varint(tx.outputs.length), outputsBytes(tx));
  if (wit) for (const i of tx.inputs) { parts.push(varint(i.witness.length)); for (const x of i.witness) parts.push(varint(x.length), x); }
  parts.push(u32le(tx.locktime));
  return cat(parts);
}
export const txidOf = tx => toHex(sha256d(serializeTx(tx, false)).reverse());
export const vsizeOf = tx => Math.ceil((3 * serializeTx(tx, false).length + serializeTx(tx, true).length) / 4);

/** BIP 143 preimage of input 0, type ALL. The last 8 bytes are the locktime and the type. */
export function bip143Preimage(tx, scriptCode, amount) {
  const i = tx.inputs[0];
  return cat([u32le(tx.version), sha256d(cat(tx.inputs.map(outpointBytes))), sha256d(cat(tx.inputs.map(x => u32le(x.sequence)))),
    outpointBytes(i), varint(scriptCode.length), scriptCode, u64le(amount), u32le(i.sequence), sha256d(outputsBytes(tx)),
    u32le(tx.locktime), u32le(1)]);
}

// ===================================================================== the lock's spend parts

/** Byte offsets where the digests D_0 .. D_h begin: 0, then just after each OP_CODESEPARATOR. */
export function codesOf(script) {
  const out = [0];
  let i = 0;
  while (i < script.length) {
    const op = script[i];
    let size = 1;
    if (op >= 1 && op <= 75) size += op;
    else if (op === 0x4c) size += 1 + script[i + 1];
    else if (op === 0x4d) size += 2 + (script[i + 1] | (script[i + 2] << 8));
    else if (op === 0x4e) throw new Error('PUSHDATA4 in a lock script');
    i += size;
    if (op === 0xab) out.push(i);
  }
  return out;
}

function bounds(D) {
  const b = D - 28;
  if (b < 2) throw new Error('D below 30');
  return [1n << BigInt(8 * b - 9), (1n << BigInt(8 * b - 1)) - 1n];
}

/** p_exact(D) = 4 n / q as a double, rounded as Python rounds an int / int. */
function pExact(D) {
  const [a, L] = bounds(D);
  const num = 4n * (L - a + 1n);
  const shift = 120n;
  return Number((num << shift) / N) / 2 ** 120;
}

/** Expected tries of the owner's search (p2wsh_pins.PinLock.owner_tries) and the run size qsb2's solver.search uses
 *  on a GPU solver (as unlock.mjs runs it): max(1, min(32, ceil(4 E / 2^29))). */
export function ownerTries(lock) {
  const key = `${lock.n},${lock.h},${lock.pins}`;
  const kept = KEPT[key];
  if (kept === undefined) throw new Error('layout without a known kept fraction: ' + key);
  let ways = 1.0, m = lock.n;
  for (let i = 0; i < lock.h; i++) {
    ways *= (m - (i < lock.pins ? i + 1 : 0)) * pExact(lock.limits[i]);
    m -= i < lock.pins ? 2 : 1;
  }
  return 1 / (ways * kept);
}
export const groupOf = lock => Math.max(1, Math.min(JOBS_A_RUN, Math.ceil(4 * ownerTries(lock) / LOCKTIME_COUNT)));

/** The most virtual bytes a spend to outSpk can take (PinLock.spend_vsize). */
export function spendVsize(lock, outSpk) {
  const items = [73];
  for (let i = 0; i < lock.h; i++) items.push(...(i < lock.pins ? [32] : []), lock.limits[i], 33, lock.openings[0].length, 33, 1);
  items.push(lock.script.length);
  const size = n => (n < 253 ? 1 : 3);
  const witness = 2 + size(items.length) + items.reduce((s, n) => s + size(n) + n, 0);
  const base = 4 + 1 + 41 + 1 + 8 + size(outSpk.length) + outSpk.length + 4;
  return Math.ceil((4 * base + witness) / 4);
}

/** Everything a search needs for one lock, made once: digest code offsets, the order of positions, the sorted
 *  targets of the solver's kernel and the sorted signed table of qsb2's `matches`. */
export function prepare(lock) {
  const codes = codesOf(lock.script);
  if (codes.length !== lock.h + 1) throw new Error('the script has not h separators');
  const order = [...Array(lock.h).keys()].sort((a, b) => lock.limits[a] - lock.limits[b] || a - b);
  const cmpBig = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  // solver.py job(): targets = sorted((v % N, j) for j, x in enumerate(s) for v in (x, -x))
  const targets = lock.scalars.flatMap((x, j) => [[mod(x), j], [mod(-x), j]]).sort((p, q) => cmpBig(p[0], q[0]) || p[1] - q[1]);
  // p2wsh.Lock._table(): sorted((v, j, e)) for (x, 1), (N - x, -1)
  const signed = lock.scalars.flatMap((x, j) => [[x, j, 1], [N - x, j, -1]]).sort((p, q) => cmpBig(p[0], q[0]) || p[1] - q[1] || p[2] - q[2]);
  const tags = lock.openings.map(o => sha256(o));
  const cutoff = factorial(lock.h - lock.pins);
  return { lock, codes, order, targets, signed, tags, cutoff, scriptCodes: codes.map(at => lock.script.subarray(at)) };
}
function factorial(k) { let f = 1; for (let i = 2; i <= k; i++) f *= i; return f; }

// ---- the solver kernel's test (search.cu pool_candidate, one shared scalar table, k = (q + 1) / 2, chained digests)
function lengthWindow(t, D) {
  const [a, L] = bounds(D);
  const neg = mod(-t);
  const u = t <= neg ? t : neg;
  return u <= L && !(u <= a - 1n);
}
export function kernelPasses(P, dig) {
  const { lock, order, targets } = P;
  const used = new Set();
  const nt = targets.length;
  for (const g of order) {
    const x = dig[g] % N, y = dig[g + 1] % N;
    const diff = mod(y - x);
    const base = mod(diff - mod(-diff));
    let lo = 0, hi = nt;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (base <= targets[mid][0]) hi = mid; else lo = mid + 1; }
    let got = -1;
    for (const t of [lo - 2, lo - 1, lo, lo + 1, 0, nt - 1]) {
      if (t < 0 || t >= nt) continue;
      if (lengthWindow(mod(base - targets[t][0]), lock.limits[g])) got = targets[t][1];
    }
    if (got < 0 || used.has(got)) return false;
    used.add(got);
  }
  return true;
}

// ---- qsb2's own test of the solver's report (PinLock.try_tx, p2wsh.Lock.matches, predicate.sign_of / items)
function signOf(z0, z1, s, D) {
  const [a, L] = bounds(D);
  const d = mod((z0 - z1) * 2n);
  for (const e of [1n, -1n]) { const t = mod(d + e * s); const u = t < N - t ? t : N - t; if (a <= u && u <= L) return e; }
  return 0n;
}
function matches(P, z0, z1, D) {
  const { signed, lock } = P;
  const d = mod((z0 - z1) * 2n);
  const key = mod(-d);
  let lo = 0, hi = signed.length;                 // bisect_left(keys, key)
  while (lo < hi) { const mid = (lo + hi) >> 1; if (signed[mid][0] < key) lo = mid + 1; else hi = mid; }
  const out = [];
  for (const t of [lo - 1, lo, 0, signed.length - 1]) {
    if (t < 0 || t >= signed.length) continue;
    const [, j, e] = signed[t];
    if (Number(signOf(z0, z1, lock.scalars[j], D)) === e && !out.some(([x, y]) => x === j && y === e)) out.push([j, e]);
  }
  return out;
}
export function picks(n, k, entries) {
  const pool = [...Array(n).keys()], idx = [], tags = [];
  for (let i = 0; i < entries.length; i++) {
    const d = pool.indexOf(entries[i]);
    if (d < 0) return null;
    pool.splice(d, 1); idx.push(d);
    if (i < k) {
      if (d + i >= pool.length || entries.slice(i + 1).includes(pool[d + i])) return null;
      tags.push(pool.splice(d + i, 1)[0]);
    }
  }
  return [idx, tags];
}
export function arrangements(n, h, k, gates, tags) {
  const G = [...new Set(gates)], T = new Set(tags);
  const memo = new Map();
  const fact = factorial(h - k);
  const go = (used, shown) => {
    const i = used.length;
    if (i === k) return fact;
    const key = [...used].sort((a, b) => a - b).join(',') + '|' + [...shown].sort((a, b) => a - b).join(',');
    if (memo.has(key)) return memo.get(key);
    const gone = new Set([...used, ...shown]);
    let total = 0;
    for (const g of G) {
      if (used.includes(g)) continue;
      let at = g + 1, skip = i;
      while (at < n && (gone.has(at) || skip)) { if (!gone.has(at)) skip--; at++; }
      if (at < n && T.has(at) && !shown.includes(at)) total += go([...used, g], [...shown, at]);
    }
    memo.set(key, total);
    return total;
  };
  return go([], []);
}
function assign(P, cand) {
  const { lock, cutoff } = P;
  const out = [];
  const go = i => {
    if (i === lock.h) {
      const got = picks(lock.n, lock.pins, out.map(([j]) => j));
      return !!got && arrangements(lock.n, lock.h, lock.pins, out.map(([j]) => j), got[1]) <= cutoff;
    }
    for (const [j, e] of cand[i]) {
      if (out.every(([x]) => x !== j)) { out.push([j, e]); if (go(i + 1)) return true; out.pop(); }
    }
    return false;
  };
  return go(0) ? out.slice() : null;
}
/** (T, A, B) of predicate.items, or null when a key would be the point at infinity. */
function items(z0, z1, s, e) {
  const t = mod((z0 - z1) * 2n + e * s);
  const c = mod(e * s * HALF);
  const a = mod((c - z1) * RINV), b = mod((-c - z0) * RINV);
  if (a === 0n || b === 0n) return null;
  return [derSignature(OPENING_R, t < N - t ? t : N - t, 1), compressPoint(scalarMulG(a)), compressPoint(scalarMulG(b))];
}
export function pythonSolution(P, dig) {
  const { lock } = P;
  const cand = new Array(lock.h);
  for (const i of P.order) { cand[i] = matches(P, dig[i + 1], dig[i], lock.limits[i]); if (!cand[i].length) return null; }
  const sol = assign(P, cand);
  if (!sol) return null;
  for (let i = 0; i < lock.h; i++) if (!items(dig[i + 1], dig[i], lock.scalars[sol[i][0]], BigInt(sol[i][1]))) return null;
  return sol;
}

// ---- the last, ordinary signature: ECDSA with the nonce of RFC 6979 and a low s (ecc.sign)
function hmac(key, msg) {
  const k = new Uint8Array(64); k.set(key.length > 64 ? sha256(key) : key);
  const ipad = k.map(b => b ^ 0x36), opad = k.map(b => b ^ 0x5c);
  return sha256(cat([opad, sha256(cat([ipad, msg]))]));
}
export function signEcdsa(key, z) {
  const x = bigToBytes(key, 32), h = bigToBytes(mod(z), 32);
  let v = new Uint8Array(32).fill(1), k = new Uint8Array(32);
  k = hmac(k, cat([v, Uint8Array.of(0), x, h])); v = hmac(k, v);
  k = hmac(k, cat([v, Uint8Array.of(1), x, h])); v = hmac(k, v);
  let nonce;
  for (;;) {
    v = hmac(k, v);
    nonce = bytesToBig(v);
    if (nonce >= 1n && nonce < N) break;
    k = hmac(k, cat([v, Uint8Array.of(0)])); v = hmac(k, v);
  }
  const r = scalarMulG(nonce)[0] % N;
  const s = mod(inv(nonce) * (z + r * key));
  if (!r || !s) throw new Error('bad signature');
  return [r, s < N - s ? s : N - s];
}

/** The witness of p2wsh_pins.PinLock.witness. */
export function witnessOf(P, dig, sol) {
  const { lock, tags, cutoff } = P;
  const got = picks(lock.n, lock.pins, sol.map(([j]) => j));
  if (!got) throw new Error('the pins of this solution cannot be met');
  const [idx, tg] = got;
  const left = arrangements(lock.n, lock.h, lock.pins, sol.map(([j]) => j), tg);
  if (left > cutoff) throw new Error('this solution leaves a forger too many arrangements');
  const groups = sol.map(([j, e], i) => {
    const [T, A, B] = items(dig[i + 1], dig[i], lock.scalars[j], BigInt(e));
    return [...(i < lock.pins ? [tags[tg[i]]] : []), T, A, lock.openings[j], B, encodeScriptNum(idx[i])];
  });
  const [r, s] = signEcdsa(lock.key, dig[lock.h]);
  return [derSignature(r, s, 1), ...groups.reverse().flat(), lock.script];
}

// ===================================================================== digests by midstate (for the engines)

const SHA_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const rotr = (x, n) => (x >>> n) | (x << (32 - n));
/** Working variables after `rounds` rounds of block w from state s (no feed-forward). */
function rounds(s, w, from, to, vars) {
  let [a, b, c, d, e, f, g, h] = vars || s;
  const W = Array.from(w);
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15], y = W[i - 2];
    W[i] = (W[i - 16] + (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + W[i - 7] + (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10))) | 0;
  }
  for (let i = from; i < to; i++) {
    const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + W[i]) | 0;
    const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  return [a, b, c, d, e, f, g, h].map(x => x >>> 0);
}
const words = (bytes, at, n) => Array.from({ length: n }, (_, i) => ((bytes[at + 4 * i] << 24) | (bytes[at + 4 * i + 1] << 16) | (bytes[at + 4 * i + 2] << 8) | bytes[at + 4 * i + 3]) >>> 0);
function midstate(bytes, len) {
  let s = IV.slice();
  for (let off = 0; off < len; off += 64) { const v = rounds(s, words(bytes, off, 16), 0, 64); s = s.map((x, i) => (x + v[i]) >>> 0); }
  return s;
}

/** One digest's data for the engines (solver.py _digest_block): the state in front of the block with the locktime,
 *  that block (and the padding block, if any) with the locktime's bytes zero, the locktime's offset in it, and the
 *  working variables after the rounds before the locktime's word. */
export function digestData(pre) {
  const len = pre.length;
  const cut = Math.floor((len - 8) / 64) * 64;
  const at = len - 8 - cut;
  const tailLen = len - cut;
  const nb = tailLen + 9 <= 64 ? 1 : 2;
  const tail = new Uint8Array(64 * nb);
  tail.set(pre.subarray(cut));
  tail[at] = tail[at + 1] = tail[at + 2] = tail[at + 3] = 0;
  tail[tailLen] = 0x80;
  const bits = len * 8;
  tail[64 * nb - 4] = (bits >>> 24) & 255; tail[64 * nb - 3] = (bits >>> 16) & 255; tail[64 * nb - 2] = (bits >>> 8) & 255; tail[64 * nb - 1] = bits & 255;
  tail[64 * nb - 5] = Math.floor(bits / 2 ** 32) & 255;
  const mid = midstate(pre, cut);
  const w = words(tail, 0, 16 * nb).concat(nb === 1 ? new Array(16).fill(0) : []);
  const skip = at >> 2;
  const vars = rounds(mid, w.slice(0, 16), 0, skip);
  return { mid, pre: vars, w, skip, at, nb };
}

/** The 8 big-endian words of sha256d(preimage) for a locktime, from digestData (what the engines compute). */
export function digestWords(dd, lt) {
  const x = (((lt & 0xff) << 24) | ((lt & 0xff00) << 8) | ((lt >>> 8) & 0xff00) | (lt >>> 24)) >>> 0;
  const wi = dd.at >> 2, sh = 8 * (dd.at & 3);
  const w = dd.w.slice();
  w[wi] = (w[wi] | (x >>> sh)) >>> 0;
  if (sh) w[wi + 1] = (w[wi + 1] | (x << (32 - sh))) >>> 0;
  let v = rounds(dd.mid, w.slice(0, 16), dd.skip, 64, dd.pre);
  let st = dd.mid.map((y, i) => (y + v[i]) >>> 0);
  if (dd.nb === 2) { v = rounds(st, w.slice(16, 32), 0, 64); st = st.map((y, i) => (y + v[i]) >>> 0); }
  const m2 = st.concat([0x80000000, 0, 0, 0, 0, 0, 0, 256]);
  v = rounds(IV, m2, 0, 64);
  return IV.map((y, i) => (y + v[i]) >>> 0);
}
const wordsToBig = ws => ws.reduce((acc, x) => (acc << 32n) | BigInt(x), 0n);

/** A per-sequence job: the transaction with that sequence number and the digest data of all h + 1 digests. */
export function seqJob(P, tx, amount, seq) {
  tx.inputs[0].sequence = (SEQ_NO_RELATIVE | seq) >>> 0;
  tx.locktime = 0;
  const dds = P.scriptCodes.map(code => digestData(bip143Preimage(tx, code, amount)));
  return { seq, dds };
}

/** The digests D_0 .. D_h (as BigInt) of a job at a locktime. */
export const digestsAt = (job, lt) => job.dds.map(dd => wordsToBig(digestWords(dd, lt)));

/** What the engines get: the two digests of the strictest position, the targets' top 64 bits, the window's. All
 *  plain numbers (u32), so they can go to a worker or into a GPU buffer. */
export function engineJob(P, job) {
  const g = P.order[0];
  const top = v => [Number((v >> 224n) & 0xffffffffn), Number((v >> 192n) & 0xffffffffn)];
  const [, L] = bounds(P.lock.limits[g]);
  const W = (L >> 192n) + 16n;                     // margin for the top-word arithmetic: the host decides exactly
  const pack = dd => [...dd.mid, ...dd.pre, ...dd.w, dd.skip, dd.at, dd.nb, 0];   // 52 words
  const data = [...pack(job.dds[g]), ...pack(job.dds[g + 1]), P.targets.length, Number(W >> 32n), Number(W & 0xffffffffn), 0];
  for (const [v] of P.targets) data.push(...top(v));
  return Uint32Array.from(data);
}

// ===================================================================== the CPU engine (self-contained: runs in workers)

/** makeCpuScanner(job)(start, count, cap): locktimes in [start, start + count) whose strictest position may pass (a superset of the solver kernel's first
 *  test), ascending. `job` is engineJob's array. Returns null if more than `cap` pass. No closures: workers get its
 *  source text. */
export function makeCpuScanner(job) {
  const K = Int32Array.from([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  const J = Int32Array.from(job);
  const w = new Int32Array(16), st = new Int32Array(8), s1 = new Int32Array(8);
  const IVS = Int32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  // st := s + rounds [from, 64) of w (in place) from the working variables v (an offset into J, or -1 for s itself)
  function compress(s, so, from, v, vo) {
    let a = v[vo], b = v[vo + 1], c = v[vo + 2], d = v[vo + 3], e = v[vo + 4], f = v[vo + 5], g = v[vo + 6], h = v[vo + 7];
    for (let i = from; i < 16; i++) {
      const t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    for (let i = 16; i < 64; i++) {
      const j = i & 15;
      const x = w[(i + 1) & 15], y = w[(i + 14) & 15];
      const wi = (w[j] + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + w[(i + 9) & 15] + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) | 0;
      w[j] = wi;
      const t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[i] + wi) | 0;
      const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    st[0] = (s[so] + a) | 0; st[1] = (s[so + 1] + b) | 0; st[2] = (s[so + 2] + c) | 0; st[3] = (s[so + 3] + d) | 0;
    st[4] = (s[so + 4] + e) | 0; st[5] = (s[so + 5] + f) | 0; st[6] = (s[so + 6] + g) | 0; st[7] = (s[so + 7] + h) | 0;
  }
  let outH = 0, outL = 0;
  function digest(o, lt) {               // the top two words of the digest at J[o..o+52)
    const at = J[o + 49], wi = at >> 2, sh = 8 * (at & 3);
    const x = ((lt & 0xff) << 24) | ((lt & 0xff00) << 8) | ((lt >>> 8) & 0xff00) | (lt >>> 24);
    for (let i = 0; i < 16; i++) w[i] = J[o + 16 + i];
    w[wi] |= x >>> sh;
    if (sh && wi < 15) w[wi + 1] |= x << (32 - sh);
    compress(J, o, J[o + 48], J, o + 8);
    if (J[o + 50] === 2) {
      for (let i = 0; i < 8; i++) s1[i] = st[i];
      for (let i = 0; i < 16; i++) w[i] = J[o + 32 + i];
      if (sh && wi === 15) w[0] |= x << (32 - sh);
      compress(s1, 0, 0, s1, 0);
    }
    for (let i = 0; i < 8; i++) w[i] = st[i];
    w[8] = -2147483648; w[9] = 0; w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0; w[15] = 256;
    compress(IVS, 0, 0, IVS, 0);
    outH = st[0] >>> 0; outL = st[1] >>> 0;
  }
  const nt = J[104], Whi = J[105] >>> 0, Wlo = J[106] >>> 0;
  const th = new Float64Array(nt), tl = new Float64Array(nt);
  for (let i = 0; i < nt; i++) { th[i] = J[108 + 2 * i] >>> 0; tl[i] = J[109 + 2 * i] >>> 0; }
  const M = 4294967296;
  function near(bh, bl, t) {             // (base - target) mod 2^64 within W of 0, on either side
    if (t < 0 || t >= nt) return false;
    let dl = bl - tl[t], dh = bh - th[t];
    if (dl < 0) { dl += M; dh -= 1; }
    if (dh < 0) dh += M;
    if (dh < Whi || (dh === Whi && dl <= Wlo)) return true;
    let nl = M - dl, nh = M - 1 - dh;    // 2^64 - d
    if (nl === M) { nl = 0; nh += 1; }
    return nh < Whi || (nh === Whi && nl <= Wlo);
  }
  return function scan(start, count, cap) {
  const hits = [];
  for (let k = 0; k < count; k++) {
    const lt = (start + k) >>> 0;
    digest(0, lt); const xh = outH, xl = outL;
    digest(52, lt);
    let dl = outL - xl, dh = outH - xh;    // diff = Y - X mod 2^64
    if (dl < 0) { dl += M; dh -= 1; }
    if (dh < 0) dh += M;
    let bl = dl * 2, bh = dh * 2;          // base = 2 diff mod 2^64
    if (bl >= M) { bl -= M; bh += 1; }
    if (bh >= M) bh -= M;
    let lo = 0, hi = nt;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (bh < th[mid] || (bh === th[mid] && bl <= tl[mid])) hi = mid; else lo = mid + 1; }
    if (near(bh, bl, lo - 2) || near(bh, bl, lo - 1) || near(bh, bl, lo) || near(bh, bl, lo + 1) || near(bh, bl, 0) || near(bh, bl, nt - 1)) {
      hits.push(lt);
      if (hits.length > cap) return null;
    }
  }
  return hits;
  };
}
export const cpuScan = (job, start, count, cap) => makeCpuScanner(job)(start, count, cap);

// ===================================================================== the WebGPU engine

export const WGSL = /* wgsl */ `
@group(0) @binding(0) var<storage, read> job: array<u32>;
@group(0) @binding(1) var<storage, read_write> hits: array<atomic<u32>>;
@group(0) @binding(2) var<uniform> prm: vec4<u32>;          // start, count, cap, row width (threads)

var<private> K: array<u32, 64> = array<u32, 64>(
  0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
  0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
  0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
  0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
  0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
  0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u);

fn rotr(x: u32, n: u32) -> u32 { return (x >> n) | (x << (32u - n)); }

struct S8 { a: u32, b: u32, c: u32, d: u32, e: u32, f: u32, g: u32, h: u32 }

fn compress(s: S8, v0: S8, skip: u32, w0: array<u32, 16>) -> S8 {
  var w = w0;
  var v = v0;
  for (var i = 0u; i < 64u; i++) {
    if (i >= 16u) {
      let x = w[(i + 1u) & 15u]; let y = w[(i + 14u) & 15u];
      w[i & 15u] = w[i & 15u] + (rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u)) + w[(i + 9u) & 15u] + (rotr(y, 17u) ^ rotr(y, 19u) ^ (y >> 10u));
    }
    if (i >= skip) {
      let t1 = v.h + (rotr(v.e, 6u) ^ rotr(v.e, 11u) ^ rotr(v.e, 25u)) + ((v.e & v.f) ^ (~v.e & v.g)) + K[i] + w[i & 15u];
      let t2 = (rotr(v.a, 2u) ^ rotr(v.a, 13u) ^ rotr(v.a, 22u)) + ((v.a & v.b) ^ (v.a & v.c) ^ (v.b & v.c));
      v.h = v.g; v.g = v.f; v.f = v.e; v.e = v.d + t1; v.d = v.c; v.c = v.b; v.b = v.a; v.a = t1 + t2;
    }
  }
  return S8(s.a + v.a, s.b + v.b, s.c + v.c, s.d + v.d, s.e + v.e, s.f + v.f, s.g + v.g, s.h + v.h);
}

fn at8(o: u32) -> S8 { return S8(job[o], job[o + 1u], job[o + 2u], job[o + 3u], job[o + 4u], job[o + 5u], job[o + 6u], job[o + 7u]); }

fn digest(o: u32, lt: u32) -> vec2<u32> {
  let at = job[o + 49u];
  let wi = at >> 2u;
  let sh = 8u * (at & 3u);
  let x = ((lt & 0xffu) << 24u) | ((lt & 0xff00u) << 8u) | ((lt >> 8u) & 0xff00u) | (lt >> 24u);
  var w: array<u32, 16>;
  for (var i = 0u; i < 16u; i++) {
    var v = job[o + 16u + i];
    if (i == wi) { v = v | (x >> sh); }
    if (sh != 0u && i == wi + 1u) { v = v | (x << (32u - sh)); }
    w[i] = v;
  }
  let mid = at8(o);
  var st = compress(mid, at8(o + 8u), job[o + 48u], w);
  if (job[o + 50u] == 2u) {
    for (var i = 0u; i < 16u; i++) {
      var v = job[o + 32u + i];
      if (sh != 0u && i + 16u == wi + 1u) { v = v | (x << (32u - sh)); }
      w[i] = v;
    }
    st = compress(st, st, 0u, w);
  }
  let iv = S8(0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u);
  let m = array<u32, 16>(st.a, st.b, st.c, st.d, st.e, st.f, st.g, st.h, 0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 256u);
  let z = compress(iv, iv, 0u, m);
  return vec2<u32>(z.a, z.b);
}

fn le64(a: vec2<u32>, b: vec2<u32>) -> bool { return a.x < b.x || (a.x == b.x && a.y <= b.y); }
fn sub64(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
  let lo = a.y - b.y;
  return vec2<u32>(a.x - b.x - select(0u, 1u, a.y < b.y), lo);
}
fn targ(i: u32) -> vec2<u32> { return vec2<u32>(job[108u + 2u * i], job[109u + 2u * i]); }

@compute @workgroup_size(256)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  let idx = gid.y * prm.w + gid.x;
  if (idx >= prm.y) { return; }
  let lt = prm.x + idx;
  let X = digest(0u, lt);
  let Y = digest(52u, lt);
  let d = sub64(Y, X);
  let base = vec2<u32>((d.x << 1u) | (d.y >> 31u), d.y << 1u);
  let nt = job[104u];
  let W = vec2<u32>(job[105u], job[106u]);
  var lo = 0u; var hi = nt;
  loop {
    if (lo >= hi) { break; }
    let mid = (lo + hi) >> 1u;
    if (le64(base, targ(mid))) { hi = mid; } else { lo = mid + 1u; }
  }
  var hit = false;
  var cands = array<u32, 6>(lo - 2u, lo - 1u, lo, lo + 1u, 0u, nt - 1u);   // wraps below 0 to huge: skipped
  for (var c = 0u; c < 6u; c++) {
    let t = cands[c];
    if (t < nt) {
      let df = sub64(base, targ(t));
      if (le64(df, W) || le64(sub64(vec2<u32>(0u, 0u), df), W)) { hit = true; }
    }
  }
  if (hit) {
    let p = atomicAdd(&hits[0], 1u);
    if (p < prm.z) { atomicStore(&hits[1u + p], lt); }
  }
}
`;

export async function gpuEngine() {
  const gpu = globalThis.navigator?.gpu;
  if (!gpu) throw new Error('WebGPU is not available in this browser');
  const adapter = await gpu.requestAdapter({ powerPreference: 'high-performance' });
  if (!adapter) throw new Error('no WebGPU adapter');
  const device = await adapter.requestDevice();
  const module = device.createShaderModule({ code: WGSL });
  const info = await module.getCompilationInfo?.();
  const errs = info?.messages?.filter(m => m.type === 'error') || [];
  if (errs.length) throw new Error('WGSL: ' + errs.map(m => `${m.lineNum}:${m.linePos} ${m.message}`).join('; '));
  const pipeline = await device.createComputePipelineAsync({ layout: 'auto', compute: { module, entryPoint: 'main' } });
  const CAP = 4096, ROW = 32768 * 256;
  const hitBuf = device.createBuffer({ size: 4 * (CAP + 1), usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST });
  const readBuf = device.createBuffer({ size: 4 * (CAP + 1), usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST });
  const prmBuf = device.createBuffer({ size: 16, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
  let jobBuf = null, bind = null, lost = null;
  device.lost.then(i => { lost = i.message || 'device lost'; });
  const name = (adapter.info && (adapter.info.description || adapter.info.vendor)) || 'GPU';
  return {
    kind: 'webgpu', name, cap: CAP,
    setJob(job) {
      jobBuf?.destroy();
      jobBuf = device.createBuffer({ size: job.byteLength, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST });
      device.queue.writeBuffer(jobBuf, 0, job);
      bind = device.createBindGroup({ layout: pipeline.getBindGroupLayout(0), entries: [
        { binding: 0, resource: { buffer: jobBuf } }, { binding: 1, resource: { buffer: hitBuf } }, { binding: 2, resource: { buffer: prmBuf } }] });
    },
    async scan(start, count) {
      if (lost) throw new Error('the GPU stopped: ' + lost);
      device.queue.writeBuffer(hitBuf, 0, new Uint32Array([0]));
      device.queue.writeBuffer(prmBuf, 0, new Uint32Array([start >>> 0, count, CAP, ROW]));
      const enc = device.createCommandEncoder();
      const pass = enc.beginComputePass();
      pass.setPipeline(pipeline); pass.setBindGroup(0, bind);
      const groups = Math.ceil(count / 256);
      pass.dispatchWorkgroups(Math.min(groups, 32768), Math.ceil(groups / 32768));
      pass.end();
      enc.copyBufferToBuffer(hitBuf, 0, readBuf, 0, 4 * (CAP + 1));
      device.queue.submit([enc.finish()]);
      await readBuf.mapAsync(GPUMapMode.READ);
      const got = new Uint32Array(readBuf.getMappedRange().slice(0));
      readBuf.unmap();
      if (got[0] > CAP) return null;
      return Array.from(got.subarray(1, 1 + got[0])).sort((a, b) => a - b);
    },
    dispose() { jobBuf?.destroy(); hitBuf.destroy(); readBuf.destroy(); prmBuf.destroy(); device.destroy(); },
  };
}

// ===================================================================== the CPU engine in workers (browser or Node)

const WORKER_SRC = `const makeCpuScanner = ${makeCpuScanner.toString()};
let scan = null;
const onMsg = m => {
  if (m.job) { scan = makeCpuScanner(m.job); return; }
  const hits = scan(m.start, m.count, m.cap);
  post({ id: m.id, hits });
};
let post;
if (typeof self !== 'undefined' && typeof self.postMessage === 'function') { post = x => self.postMessage(x); self.onmessage = e => onMsg(e.data); }
else { const { parentPort } = typeof require === 'function' ? require('node:worker_threads') : process.getBuiltinModule('node:worker_threads'); post = x => parentPort.postMessage(x); parentPort.on('message', onMsg); }`;

/** CPU workers. In a browser: Blob workers; in Node: worker_threads (pass `NodeWorker`). */
export function cpuEngine({ threads, NodeWorker } = {}) {
  threads = threads || globalThis.navigator?.hardwareConcurrency || 4;
  const workers = [];
  for (let i = 0; i < threads; i++) {
    let w;
    if (NodeWorker) w = new NodeWorker(WORKER_SRC, { eval: true });
    else w = new Worker(URL.createObjectURL(new Blob([WORKER_SRC], { type: 'text/javascript' })));
    workers.push(w);
  }
  let nextId = 0;
  const pending = new Map();
  const onData = d => { const p = pending.get(d.id); if (p) { pending.delete(d.id); p(d.hits); } };
  for (const w of workers) {
    if (NodeWorker) w.on('message', onData); else w.onmessage = e => onData(e.data);
  }
  const CAP = 4096;
  return {
    kind: 'cpu', name: `${threads} CPU threads`, cap: CAP, threads,
    setJob(job) { for (const w of workers) w.postMessage({ job }); },
    async scan(start, count) {
      const per = Math.ceil(count / workers.length);
      const parts = await Promise.all(workers.map((w, i) => {
        const s = i * per, c = Math.max(0, Math.min(per, count - s));
        if (!c) return Promise.resolve([]);
        return new Promise(res => { const id = nextId++; pending.set(id, res); w.postMessage({ id, start: (start + s) >>> 0, count: c, cap: CAP }); });
      }));
      if (parts.some(p => p === null)) return null;
      const all = parts.flat();
      return all.length > CAP ? null : all.sort((a, b) => a - b);
    },
    dispose() { for (const w of workers) w.terminate(); },
  };
}

/** The engine for a single thread, in this thread (tests, tiny searches). */
export function inlineEngine() {
  let scan = null;
  return { kind: 'inline', name: 'this thread', cap: 4096, setJob(j) { scan = makeCpuScanner(j); }, async scan(start, count) { return scan(start >>> 0, count, 4096); }, dispose() {} };
}

// ===================================================================== the search and the spend

/** Finds the first locktime >= `from` in this job at which the solver's kernel passes, or null. Scans in batches;
 *  a batch with too many candidates is split. onTries(n) after each batch. */
async function firstKernelHit(P, job, engine, opts) {
  engine.setJob(engineJob(P, job));
  let pos = 0;
  while (pos < LOCKTIME_COUNT) {
    if (opts.signal?.aborted) throw new Error('stopped');
    const n = Math.min(opts.batch(), LOCKTIME_COUNT - pos);
    const t0 = Date.now();
    const lt = await scanRange(P, job, engine, LOCKTIME_START + pos, n, opts);
    opts.timed?.(n, Date.now() - t0);
    if (lt !== null) { opts.onTries(lt - (LOCKTIME_START + pos) + 1); return lt; }
    opts.onTries(n);
    pos += n;
  }
  return null;
}
async function scanRange(P, job, engine, start, count, opts) {
  const hits = await engine.scan(start, count);
  if (hits === null) {                             // too many candidates: halves, in order
    if (count <= 1) throw new Error('engine overflow on one locktime');
    const h = Math.floor(count / 2);
    const a = await scanRange(P, job, engine, start, h, opts);
    return a !== null ? a : scanRange(P, job, engine, start + h, count - h, opts);
  }
  for (const lt of hits) {
    opts.candidates++;
    if (kernelPasses(P, digestsAt(job, lt))) return lt;
  }
  return null;
}

/** Sat offsets (in the vault output) that a spend paying `out` sats would lose to the fee. The spend has one input and
 *  one output, so the sat at offset k of the vault output lands at offset k of the new output if k < out, and goes to
 *  the miners otherwise. Offsets that are not whole numbers >= 0 are returned too (they cannot be checked). */
export function lostOffsets(offsets, out) {
  return (offsets || []).filter(k => !Number.isSafeInteger(k) || k < 0 || k >= out);
}

/** The spend of unlock.mjs: lock (from lockFromJson), the vault's outpoint and amount, the destination address,
 *  the fee in sats. keep: sat offsets in the vault output that must reach the destination (inscriptions): the spend is
 *  refused if the fee would take any of them. engine: gpuEngine() / cpuEngine() / inlineEngine().
 *  progress({tries, seq, candidates, rate}). Returns { hex, txid, vsize, seq, locktime, tries, fee, out, spentJson }. */
export async function buildSpend({ lock, outpoint, amount, to, fee, keep = [], engine, progress, signal, batch }) {
  const [txid, voutStr] = String(outpoint).split(':');
  const vout = Number(voutStr);
  if (!/^[0-9a-f]{64}$/.test(txid) || !Number.isInteger(vout) || vout < 0) throw new Error('outpoint: <txid>:<vout>');
  if (!Number.isSafeInteger(amount) || !Number.isSafeInteger(fee)) throw new Error('amount and fee: whole sats');
  if (lock.spentBy) throw new Error(`this vault was already spent by ${lock.spentBy}: a second spend would reveal more`);
  const dest = decodeAddress(to, lock.network);
  if (dest.kind === 'p2wsh' && toHex(dest.program) === toHex(sha256(lock.script))) throw new Error('the destination is this same vault');
  const out = amount - fee;
  if (out < DUST) throw new Error(`a fee of ${fee} sats leaves ${out}: under ${DUST}, nothing could be paid out`);
  const lost = lostOffsets(keep, out);
  if (lost.length) throw new Error(`the sat at offset ${lost[0]} of the vault output (an inscription) would go to the fee: ` +
    `only offsets 0 to ${out - 1} reach the destination. Lower the fee rate, or do not spend this output this way`);
  const most = spendVsize(lock, dest.spk);
  if (fee < most - 1) throw new Error(`a fee of ${fee} sats is under 1 sat/vB for this spend of ${most} vB`);
  const P = prepare(lock);
  const tx = makeTx(txid, vout, out, dest.spk);
  const group = groupOf(lock), expected = ownerTries(lock);
  const st = { tries: 0, candidates: 0, rejected: 0, seq: 1, t0: Date.now(), expected, group };
  let size = batch || (engine.kind === 'webgpu' ? 1 << 20 : Math.min(1 << 24, (engine.threads || 1) << 16));
  const opts = {
    signal, get candidates() { return st.candidates; }, set candidates(v) { st.candidates = v; },
    batch: () => size,
    timed: (n, ms) => {                            // aim at ~150 ms a batch on a GPU (responsive, no watchdog), ~1 s on CPU
      if (batch) return;
      const want = engine.kind === 'webgpu' ? 150 : 1000;
      if (ms < want / 2 && size < (1 << 24)) size *= 2; else if (ms > want * 2 && size > 1 << 12) size >>= 1;
    },
    onTries: n => { st.tries += n; progress?.({ ...st, elapsed: (Date.now() - st.t0) / 1000 }); },
  };
  let first = 1;
  for (;;) {
    let found = null;
    for (let seq = first; seq < first + group; seq++) {
      st.seq = seq;
      const job = seqJob(P, tx, amount, seq);
      const lt = await firstKernelHit(P, job, engine, opts);
      if (lt !== null) { found = { job, lt }; break; }
    }
    if (found) {
      const dig = digestsAt(found.job, found.lt);
      tx.inputs[0].sequence = (SEQ_NO_RELATIVE | found.job.seq) >>> 0;
      tx.locktime = found.lt;
      // the engines' midstates against a plain sha256d of each preimage
      P.scriptCodes.forEach((code, k) => {
        if (bytesToBig(sha256d(bip143Preimage(tx, code, amount))) !== dig[k]) throw new Error('internal: digest mismatch');
      });
      const sol = pythonSolution(P, dig);
      if (sol) {
        tx.inputs[0].witness = witnessOf(P, dig, sol);
        const vsize = vsizeOf(tx);
        if (fee < vsize) throw new Error(`a fee of ${fee} sats is under 1 sat/vB for this spend of ${vsize} vB`);
        const hex = toHex(serializeTx(tx, true));
        const id = txidOf(tx);
        return { hex, txid: id, vsize, seq: found.job.seq, locktime: found.lt, tries: st.tries, candidates: st.candidates, fee, out,
          rejected: st.rejected, seconds: (Date.now() - st.t0) / 1000 };
      }
      st.rejected++;                               // qsb2 skips the rest of this run
    }
    first += group;
  }
}

// ===================================================================== a check of a finished spend

/** Parses a raw transaction (hex) far enough to check a spend: version, inputs, outputs, witness, locktime. */
export function parseTx(hex) {
  const b = fromHex(hex); let i = 0;
  const rd = n => { const s = b.subarray(i, i + n); i += n; if (s.length !== n) throw new Error('short tx'); return s; };
  const u32 = () => { const s = rd(4); return (s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24)) >>> 0; };
  const vi = () => { const v = rd(1)[0]; if (v < 0xfd) return v; if (v === 0xfd) { const s = rd(2); return s[0] | (s[1] << 8); } return u32(); };
  const tx = { version: u32(), inputs: [], outputs: [] };
  const seg = b[i] === 0 && b[i + 1] === 1; if (seg) i += 2;
  for (let n = vi(); n--;) { const txid = toHex(rd(32).slice().reverse()); const vout = u32(); rd(vi()); tx.inputs.push({ txid, vout, sequence: u32(), witness: [] }); }
  for (let n = vi(); n--;) { const v = rd(8); let value = 0; for (let k = 7; k >= 0; k--) value = value * 256 + v[k]; tx.outputs.push({ value, spk: rd(vi()).slice() }); }
  if (seg) for (const inp of tx.inputs) for (let n = vi(); n--;) inp.witness.push(rd(vi()).slice());
  tx.locktime = u32();
  if (i !== b.length) throw new Error('trailing bytes');
  return tx;
}
