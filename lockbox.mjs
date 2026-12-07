// Optional encryption of lock.json at rest: scrypt (N=2^17, r=8, p=1) + AES-256-GCM. Text format:
//   pqsb-lockbox-1:<salt b64>:<iv b64>:<tag b64>:<ciphertext b64>
import { scryptSync, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';

const TAG = 'pqsb-lockbox-1';
const SCRYPT = { N: 1 << 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

export function passphrase() {
  const p = process.env.PQSB_PASS;
  if (!p || p.length < 16) {
    console.error('set PQSB_PASS to a passphrase of 16+ characters (PowerShell: $env:PQSB_PASS = \'...\')');
    process.exit(2);
  }
  return p;
}

export function encryptLock(text, pass) {
  const salt = randomBytes(16), iv = randomBytes(12);
  const key = scryptSync(pass, salt, 32, SCRYPT);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return [TAG, salt, iv, c.getAuthTag(), ct].map((x, i) => i ? x.toString('base64') : x).join(':') + '\n';
}

export function decryptLock(blob, pass) {
  const [tag, salt, iv, at, ct] = blob.trim().split(':');
  if (tag !== TAG) throw new Error('not a pqsb lockbox file');
  const key = scryptSync(pass, Buffer.from(salt, 'base64'), 32, SCRYPT);
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  d.setAuthTag(Buffer.from(at, 'base64'));
  try { return Buffer.concat([d.update(Buffer.from(ct, 'base64')), d.final()]).toString('utf8'); }
  catch { throw new Error('wrong passphrase or damaged file'); }
}
