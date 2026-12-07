#!/usr/bin/env node
// node cli.mjs [--level 88] [--network main|test|signet|regtest] [--count N] [--out DIR]
//              [--limits 59,59,... --n 79 --pins 4]   (custom layouts: tests only, refused on main)
// Writes DIR/lock-<i>.json (secrets inside: keep them private) and prints each address to fund once.
import { mkdirSync, existsSync, openSync, writeSync, fsyncSync, closeSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { generateLock, lockToJson, lockFromJson, toHex, LEVELS, DEFAULT_LEVEL, NETWORK_HRP } from './pqsb-vault.js';

function usage(msg) {
  if (msg) console.error('error: ' + msg);
  console.error('usage: node cli.mjs [--level ' + Object.keys(LEVELS).join('|') + '] [--network ' +
    Object.keys(NETWORK_HRP).join('|') + '] [--count N] [--out DIR] [--limits D,D,... --n N --pins K]');
  process.exit(2);
}

const opts = { level: String(DEFAULT_LEVEL), network: 'main', count: '1', out: '.' };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '-h' || a === '--help') usage();
  const m = /^--(level|network|count|out|limits|n|pins)$/.exec(a);
  if (!m || i + 1 >= argv.length) usage('unknown or incomplete option ' + a);
  opts[m[1]] = argv[++i];
}

const level = Number(opts.level);
if (!LEVELS[level]) usage('unknown level ' + opts.level);
if (!NETWORK_HRP[opts.network]) usage('unknown network ' + opts.network);
const count = Number(opts.count);
if (!Number.isInteger(count) || count < 1 || count > 10000) usage('--count: 1 to 10000');

const layout = {};
if (opts.limits !== undefined) layout.limits = opts.limits.split(',').map(x => Number(x.trim()));
if (opts.n !== undefined) layout.n = Number(opts.n);
if (opts.pins !== undefined) layout.pins = Number(opts.pins);
const custom = Object.keys(layout).length > 0;
if (custom && opts.network === 'main') usage('custom limits/n/pins are for tests: not on main');

const dir = resolve(opts.out);
mkdirSync(dir, { recursive: true });
for (let i = 0; i < count; i++) {
  const file = join(dir, `lock-${i}.json`);
  if (existsSync(file)) { console.error(`${file} exists: one file a lock, never overwritten`); process.exit(1); }
}
for (let i = 0; i < count; i++) {
  const lock = generateLock({ level, network: opts.network, ...layout });
  const file = join(dir, `lock-${i}.json`);
  const fd = openSync(file, 'wx', 0o600);
  try { writeSync(fd, JSON.stringify(lockToJson(lock), null, 1) + '\n'); fsyncSync(fd); } finally { closeSync(fd); }
  const back = lockFromJson(readFileSync(file, 'utf8'));          // the file as stored must give the same lock
  if (back.address !== lock.address || toHex(back.script) !== toHex(lock.script)) {
    console.error(`${file}: reading the file back gives another lock: do not fund it`);
    process.exit(1);
  }
  const what = lock.level ? `level ${lock.level}` : `custom layout limits [${lock.limits}] n ${lock.n} pins ${lock.pins}`;
  console.log(`${file}: ${what}, ${lock.script.length} bytes, ${lock.ops} ops`);
  console.log(`  fund once: ${lock.address}`);
}
console.error('note: each lock file holds the secrets of its lock: keep it private and backed up' +
  (process.platform === 'win32' ? '; on Windows its permissions are those of the folder (mode 600 has no effect)' : ''));
