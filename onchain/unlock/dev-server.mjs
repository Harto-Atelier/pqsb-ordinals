// Local stand-in for ord and mempool.space, to try the Unlock page before inscribing it:
//   node dev-server.mjs [port]   → http://localhost:3089/
// /                       the built page at /content/<sha256(page)>i0, with the library at /content/<sha256(lib)>i0 and
//                         ord's CSP (so mempool.space is out of reach there, as on ordinals.com)
// /dev/unlock.html        the page from its source files, without the CSP (mempool.space reachable)
// /dev/selftest.html      the engines' self-test (WebGPU against the CPU code, and known spends)
// ?api=/__mempool/api     a mock of mempool.space: POST /__mock/utxo/<address> with [{txid, vout, value}] sets an
//                         address's outputs; POST /__mempool/api/tx is recorded, never relayed
// /r/inscription/<id>, /r/utxo/<op>: from POST /__mock/r/<id or op> with the JSON body ord would give
// /__vectors              test vectors from ../../test/out/vectors/*.json (regtest locks, made by make-vectors.mjs)
// Only for localhost: the vectors hold test locks' secrets.
import http from 'node:http';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { buildPage } from './build.mjs';
const PORT = +process.argv[2] || 3089;
const sha = b => createHash('sha256').update(b).digest('hex');
const here = f => new URL(f, import.meta.url);
const lib = readFileSync(here('../../pqsb-vault.js')), LIB = sha(lib) + 'i0';
const page = () => buildPage(LIB, { allowPlaceholders: true });
const CSP = { 'content-security-policy': "default-src 'self' 'unsafe-eval' 'unsafe-inline' data: blob:" };
const MOCK = { utxo: {}, r: {}, pushed: [] };
const TYPES = { html: 'text/html;charset=utf-8', js: 'text/javascript', json: 'application/json' };
http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x'), p = u.pathname;
  const send = (code, type, body, extra = {}) => { res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store', ...extra }); res.end(body); };
  let body = '';
  if (req.method === 'POST') for await (const c of req) body += c;
  if (p === '/') { const pg = page(); res.writeHead(302, { location: '/content/' + sha(pg) + 'i0' }); return res.end(); }
  if (p === '/content/' + LIB) return send(200, 'text/javascript', lib, CSP);
  if (p.startsWith('/content/')) { const pg = page(); if (p === '/content/' + sha(pg) + 'i0') return send(200, TYPES.html, pg, CSP); }
  const dev = /^\/dev\/(unlock\.html|pqsb-unlock\.js|selftest\.html)$/.exec(p);
  if (dev) return send(200, TYPES[dev[1].split('.').pop()], readFileSync(here('./' + dev[1])));
  if (p === '/pqsb-vault.js') return send(200, 'text/javascript', lib);
  // ord
  let m = /^\/r\/(inscription|utxo)\/(.+)$/.exec(p);
  if (m) return MOCK.r[m[2]] ? send(200, TYPES.json, JSON.stringify(MOCK.r[m[2]])) : send(404, 'text/plain', 'not found');
  if (req.method === 'POST' && (m = /^\/__mock\/r\/(.+)$/.exec(p))) { MOCK.r[m[1]] = JSON.parse(body); return send(200, 'text/plain', 'ok'); }
  // mempool.space
  if (req.method === 'POST' && (m = /^\/__mock\/utxo\/(.+)$/.exec(p))) { MOCK.utxo[m[1]] = JSON.parse(body); return send(200, 'text/plain', 'ok'); }
  if ((m = /^\/__mempool\/api\/address\/([^/]+)\/utxo$/.exec(p))) return send(200, TYPES.json, JSON.stringify((MOCK.utxo[m[1]] || []).map(x => ({ status: { confirmed: true }, ...x }))));
  if (p === '/__mempool/api/v1/fees/recommended') return send(200, TYPES.json, JSON.stringify({ fastestFee: 3, halfHourFee: 2, hourFee: 2, economyFee: 1, minimumFee: 1 }));
  if (req.method === 'POST' && p === '/__mempool/api/tx') { MOCK.pushed.push(body.trim()); return send(200, 'text/plain', 'mock-not-relayed-' + sha(Buffer.from(body.trim(), 'hex')).slice(0, 16)); }
  if (p === '/__mock/pushed') return send(200, TYPES.json, JSON.stringify(MOCK.pushed));
  // vectors
  if (p === '/__vectors') {
    const dir = here('../../test/out/vectors/');
    const list = existsSync(dir) ? readdirSync(dir).filter(f => f.endsWith('.json')).map(f => JSON.parse(readFileSync(new URL(f, dir), 'utf8'))) : [];
    return send(200, TYPES.json, JSON.stringify(list));
  }
  send(404, 'text/plain', 'not found');
}).listen(PORT, '127.0.0.1', () => console.log(`http://localhost:${PORT}/   library ${LIB}`));
