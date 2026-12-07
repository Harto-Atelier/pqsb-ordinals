// Local stand-in for ord, to try the page before inscribing:  node dev-server.mjs [port]  → http://localhost:3088/
// /content/<sha256(lib)>i0 = ../pqsb-vault.js, /content/<sha256(page)>i0 = the page with that id filled in,
// /r/inscription/<id> from a local table (POST /__mock/<id> with an address as the body sets one): ordinals.com sits
// behind a bot check, and on-chain the page uses ord's own /r/inscription. Same CSP as ord.
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
const PORT = +process.argv[2] || 3088;
const sha = b => createHash('sha256').update(b).digest('hex');
const lib = readFileSync(new URL('../pqsb-vault.js', import.meta.url)), LIB = sha(lib) + 'i0';
const page = readFileSync(new URL('./vault.html', import.meta.url), 'utf8').replace('__PQSB_LIB_ID__', LIB), PAGE = sha(page) + 'i0';
const MOCK = {};
const CSP = { 'content-security-policy': "default-src 'self' 'unsafe-eval' 'unsafe-inline' data: blob:" };
http.createServer(async (req, res) => {
  const p = new URL(req.url, 'http://x').pathname;
  const send = (code, type, body) => { res.writeHead(code, { 'content-type': type, ...CSP }); res.end(body); };
  if (p === '/') { res.writeHead(302, { location: '/content/' + PAGE }); return res.end(); }
  if (p === '/content/' + LIB) return send(200, 'text/javascript', lib);
  if (p === '/content/' + PAGE) return send(200, 'text/html;charset=utf-8', page);
  if (req.method === 'POST' && p.startsWith('/__mock/')) {
    let body = ''; for await (const c of req) body += c;
    MOCK[p.slice(8)] = body.trim(); return send(200, 'text/plain', 'ok');
  }
  const m = /^\/r\/inscription\/([0-9a-f]{64}i\d+)$/.exec(p);
  if (m) return MOCK[m[1]] ? send(200, 'application/json', JSON.stringify({ id: m[1], address: MOCK[m[1]], satpoint: 'mock:0:0' })) : send(404, 'text/plain', 'not found');
  send(404, 'text/plain', 'not found');
}).listen(PORT, () => console.log(`http://localhost:${PORT}/   library ${LIB}  page ${PAGE}`));
