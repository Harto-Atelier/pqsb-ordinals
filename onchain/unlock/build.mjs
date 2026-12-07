// The page to inscribe:  node build.mjs <libInscriptionId>  → dist/pqsb-unlock.html
// One self-contained HTML file: this folder's pqsb-unlock.js goes inside it (as text, loaded as a module from a blob),
// and it imports the vault library (../../pqsb-vault.js, inscribed first) from /content/<libInscriptionId>.
// The same library inscription the Re-lock page (../vault.html) uses.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

export function buildPage(id, { allowPlaceholders = false } = {}) {
  if (!/^[0-9a-f]{64}i\d+$/.test(id || '')) throw new Error('usage: node build.mjs <libInscriptionId>');
  const page = readFileSync(new URL('./unlock.html', import.meta.url), 'utf8');
  const src = readFileSync(new URL('./pqsb-unlock.js', import.meta.url), 'utf8');
  if (!page.includes('<!--PQSB_UNLOCK_SRC-->')) throw new Error('placeholder missing');
  if (!src.includes("from '../../pqsb-vault.js';")) throw new Error('the library import of pqsb-unlock.js is not where the page expects it');
  if (/<\/script|<!--/i.test(src)) throw new Error('pqsb-unlock.js cannot sit inside a <script> as it is');
  if (!allowPlaceholders) {
    if (page.includes('__PQSB_LICENSE_SHORT__')) throw new Error('fill in the license (footer of unlock.html) before building');
    if (src.includes('__PQSB_LICENSE__')) throw new Error('fill in the license header of pqsb-unlock.js before building');
    if (readFileSync(new URL('../../pqsb-vault.js', import.meta.url), 'utf8').includes('__PQSB_LICENSE__')) throw new Error('fill in the license header of pqsb-vault.js before inscribing it');
  }
  return page.replace('<!--PQSB_UNLOCK_SRC-->', `<script type="text/plain" id="pqsb-unlock-src" data-lib="${id}">\n${src}</script>`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const out = buildPage(process.argv[2]);
    mkdirSync(new URL('./dist/', import.meta.url), { recursive: true });
    writeFileSync(new URL('./dist/pqsb-unlock.html', import.meta.url), out);
    console.log(`dist/pqsb-unlock.html  (${out.length} bytes)  library /content/${process.argv[2]}`);
  } catch (e) { console.error(e.message); process.exit(2); }
}
