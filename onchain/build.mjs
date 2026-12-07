// Fills the library's inscription id into the page:  node build.mjs <libInscriptionId> [unlockPageInscriptionId]
//   → dist/pqsb-vault.html. With the Unlock page's id, "How it works" links to it.
// Inscribe ../pqsb-vault.js first (as text/javascript), wait until it is confirmed, then build and inscribe the page.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
const id = process.argv[2];
if (!/^[0-9a-f]{64}i\d+$/.test(id || '')) { console.error('usage: node build.mjs <libInscriptionId>'); process.exit(2); }
const page = readFileSync(new URL('./vault.html', import.meta.url), 'utf8');
if (!page.includes('__PQSB_LIB_ID__')) throw new Error('placeholder missing');
if (page.includes('__PQSB_LICENSE_SHORT__')) throw new Error('fill in the license (footer of vault.html) before building');
if (readFileSync(new URL('../pqsb-vault.js', import.meta.url), 'utf8').includes('__PQSB_LICENSE__')) throw new Error('fill in the license header of pqsb-vault.js before inscribing it');
mkdirSync(new URL('./dist/', import.meta.url), { recursive: true });
const unlockId = process.argv[3];
if (unlockId !== undefined && !/^[0-9a-f]{64}i\d+$/.test(unlockId)) { console.error('the Unlock page id is not an inscription id'); process.exit(2); }
const out = page.replace('__PQSB_LIB_ID__', id).replace('__PQSB_UNLOCK_LINK__',
  unlockId ? `the <a href="/content/${unlockId}">PQSB Unlock page</a>` : 'the PQSB Unlock page');
writeFileSync(new URL('./dist/pqsb-vault.html', import.meta.url), out);
console.log(`dist/pqsb-vault.html  (${out.length} bytes)  library /content/${id}`);
