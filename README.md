# pqsb-ordinals

Lock any Ordinal inscription (or plain sats) in a quantum-safe PQSB vault, and unlock it later, today, on Bitcoin
mainnet, without a soft fork.

This is a JavaScript and browser port of **PQSB** ("SegWit with pins"), a scheme by
**[Espresso Systems](https://github.com/EspressoSystems/PQSB)**. The scheme, its security analysis and the reference
tool (`qsb2`) are theirs, made for the community. This repository adds:

- a library that makes vault locks, byte-for-byte compatible with `qsb2`;
- a browser page to make a vault;
- a browser page to unlock one, with the proof of work and the signing done in the page (WebGPU or CPU);
- command-line tools for both.

All of it is CC0. The two pages and the library are also inscribed on Bitcoin, so they work with no server.

> **Read [Safety](#safety) before you put anything of value in a vault.** This code has not had an independent
> security review.

## Use it now (on-chain, nothing to install)

| | Open | Inscription |
|---|---|---|
| **Lock**: make a vault | [ordinals.com/content/b2283cdd…4bcf9ai0](https://ordinals.com/content/b2283cdd2aaf0018a4532fe151e9894c005c4c9e5a77b1c6df51c4a6084bcf9ai0) | `b2283cdd2aaf0018a4532fe151e9894c005c4c9e5a77b1c6df51c4a6084bcf9ai0` |
| **Unlock**: open a vault | [ordinals.com/content/5b49adcc…7cb75fi0](https://ordinals.com/content/5b49adcc6fd6b82225614ac6a047ed7c45d24ffbf0633ba2540ef5e1697cb75fi0) | `5b49adcc6fd6b82225614ac6a047ed7c45d24ffbf0633ba2540ef5e1697cb75fi0` |
| Library (`pqsb-vault.js`) | `/content/4d04ae28…ccbf3ei0` | `4d04ae288a0ed438b22739a4fb48538be843e5844c211ec6b530112680ccbf3ei0` |

These are v2. The v1 pages stay on-chain but should not be used:

- Vault v1 (`adc8d975…6f7b68i0`) shows the vault address before you have proved you saved the lock file. Inside a
  sandboxed preview the download fails silently, so you could fund an address you cannot open. v2 shows the address
  only after you load the saved lock back in.
- Unlock v1 (`62b25b8d…abcc5ci0`) warns, but still lets you sign, when an inscription sits past the sats that stay in
  the new output; that inscription would go to the miners as fee. v2 refuses such a spend.

Open the pages through **`/content/<id>`** as linked above. Marketplaces, wallets and the `/inscription/` page show
inscriptions inside sandboxed iframes, and those block file downloads without telling the page. Both v2 pages warn you
when they are inside one, and let you copy the lock by hand.

### Lock an inscription

1. Open **Lock**, choose a level and press **Generate**.
2. Press **Download lock file** (or copy the lock text by hand). Then load the file you saved, or paste its text,
   under **Prove you have it**. The address appears only when it gives back the same vault.
3. Keep the lock file offline, in two places. It is not encrypted, and whoever holds it can open the vault.
4. From your wallet, send the inscription to the vault address with **at least 1,500 sats** on its output. That
   postage pays the fee of the way out. Keep the inscription on the **first sat** of the output (wallets do this by
   default when you send one inscription).
5. Send **one** output to that address, **once**. Never send anything else to it.

### Unlock it

1. Open **Unlock** and load the lock file.
2. Find the vault's output. On ordinals.com the page cannot reach mempool.space, so enter it by hand: the inscription
   id (looked up through the page's own ord node), or `txid:vout` and the amount.
3. Enter your Taproot address and the fee rate. Unlocking costs about 1,072 vB; the fee is reckoned on 1,080 vB and
   comes out of the sats in the vault. The page checks where each inscription sits in the vault output and refuses to
   sign if the fee would take it (see [Fees](#fees)).
4. Press **Find and sign**. Level 80 takes about 3.7 billion tries on average: seconds to a couple of minutes on a
   GPU, minutes on a CPU.
5. Copy the signed transaction (hex) and publish it at [mempool.space/tx/push](https://mempool.space/tx/push) or with
   your node. Only after it is in a block has the inscription left the vault.

The transaction has one input and one output, so the inscribed sat (the vault output's first sat) lands on the first
sat of your output.

## Levels

A level is how much work it takes to open the vault, for you and for anyone else. These are the official layouts;
custom layouts are refused on mainnet.

| Level | Expected time to unlock (one RTX 4050-class GPU, reference solver) |
|---|---|
| 80 | about 10 seconds |
| 87 | about 8 minutes |
| 88 | about 30 minutes (the library's default) |
| 95 | about a day and a half |

The browser engine is slower than the reference solver, and the luck varies: a search may take half or twice the
average.

## Safety

- **The lock file is a bearer key.** Whoever has it can open the vault, and whoever loses it loses what is inside.
  Keep it offline. `lockbox.mjs` can encrypt it at rest (scrypt and AES-256-GCM).
- **One output, once.** A vault holds one output. After an unlock its secrets are public, so the vault can never be
  used again. To lock again, make a new vault.
- **Publish one unlock only.** Never sign and publish a second, different spend of the same vault: it would reveal
  more of its secrets.
- **Unlocking ends the protection.** Once the inscription is on an ordinary Taproot address it is no longer
  quantum-safe. PQSB is a way to hold coins and inscriptions safely now, until Bitcoin adopts post-quantum outputs
  (for example BIP-360) by soft fork.
- **Not audited.** This port matches `qsb2` byte for byte in the tests below, but no one outside has reviewed it.
  The library is not constant-time (JavaScript BigInt cannot be). Make keys on a machine you trust.
- **Fees.** The way out is paid from the sats in the vault, so they set the highest fee rate you can unlock at. See
  [Fees](#fees).

## Fees

The unlock has one input (the vault output) and one output (your address), about 1,072 vB, budgeted at 1,080 vB. The
output must keep at least 330 sats (the dust limit), and every inscription in the vault output must stay within what
the output keeps:

```
highest fee rate  = (sats in the vault - 330) / 1,080
an inscription on sat k of the vault output is kept only if  k < sats in the vault - fee
```

| Sats in the vault | Highest fee rate |
|---|---|
| 1,500 (PARASITE) | about 1.08 sat/vB |
| 3,000 | about 2.5 sat/vB |
| 5,000 | about 4.3 sat/vB |
| 10,000 | about 9 sat/vB |

With 1,500 sats you unlock when fees are low (often the case: blocks regularly clear at 1 sat/vB and below), or wait.
Put more sats in the vault when you lock if you want room for fee spikes.

Raising the fee afterwards is possible only by CPFP: a second transaction spending the new output with a higher fee.
That output holds the inscription, so do it only with an ordinals-aware wallet that sends the inscription where you
want it. The vault spend itself cannot be replaced or topped up with another input: its signatures and its proof of
work commit to this exact transaction.

## The lock file

A JSON file in the same shape as `qsb2`'s `p2wsh-pins` lock:

```
{ "lock": "p2wsh-pins", "network": "main", "limits": [...], "pins": 4,
  "scalars": [...secret...], "key": "...secret...", "script": "...", "spent_by": null }
```

`scalars` and `key` are the secrets. `script` is the P2WSH witness script, and the address is its SHA-256. The library
rebuilds the script from the secrets and refuses a file that does not match.

## Command line

Node 22 or newer.

```sh
# make a vault (writes lock-0.json: keep it secret) and print the address to fund once
node cli.mjs --level 80 --out my-vaults

# unlock to your Taproot; writes <lock>.spend.hex and marks the lock as spent; never broadcasts
node unlock.mjs --lock my-vaults/lock-0.json --outpoint <txid>:<vout> --to bc1p... --fee-rate 1
```

`unlock.mjs` assumes the inscription is on the first sat of the vault output. If it is not, pass its offset with
`--keep-offset N` (repeat it for several); it refuses a spend whose fee would take any of them.

`unlock.mjs` also takes a `.lock.enc` file encrypted with `lockbox.mjs` (it asks for `PQSB_PASS`).

`unlock.mjs` drives Espresso's reference tool and its solver, which are **not included** here:

1. Clone [github.com/EspressoSystems/PQSB](https://github.com/EspressoSystems/PQSB) (tested at commit `944bc93`), for
   example into `third_party/PQSB`.
2. Build its solver in `pqai-btc-everything/implementation-app/solver/` following its README. On Windows with an
   NVIDIA card, copy `solver-windows/build_win.bat` and `solver-windows/win_compat.h` there and run the `.bat`.
3. Point the tools at it with `--qsb2 <…/implementation-app>` (or `QSB2_REPO`) and `--solver <path>` (or
   `PQSB_SOLVER`).

If you have no NVIDIA card, use the Unlock page: its engine runs on any WebGPU GPU or on the CPU.

## Tests

The tests check this code against Espresso's `qsb2`, so they need the clone described above:

```sh
export QSB2_REPO=/path/to/PQSB/pqai-btc-everything/implementation-app
export PQSB_SOLVER=/path/to/solver/search        # optional: T6 and T8 need it
node test/run_all.mjs        # T1–T7 and the unit tests
node test/t8_unlock.mjs      # the browser Unlock builds the same transaction as unlock.mjs, byte for byte
```

One test needs only Node, no clone and no GPU:

```sh
node test/t9_public.mjs      # public regtest fixtures: exact signed bytes, where the inscription lands, offset guard
```

`test/fixtures/` holds regtest locks with throwaway keys, and the spends that Espresso's reference tool built for them
(`test/make-fixtures.mjs`, which needs the clone). Never fund their addresses.

| Test | What it checks |
|---|---|
| T1 | lock files from this library load in `qsb2` and give the same address |
| T2 | 216 locks cross-built both ways (JS → `qsb2`, `qsb2` → JS) |
| T3 | damaged files and boundary cases are refused |
| T4 | a spend at test limits: `qsb2`'s search, witness and script run |
| T5 | sanity checks on the randomness |
| T6 | a real level-80 spend with the GPU solver (optional) |
| T7 | hardening: broken RNG refused, mainnet layouts only, `spent_by` kept |
| T8 | browser Unlock vs `unlock.mjs`: the same signed transaction |
| T9 | Node only: the public fixtures, byte for byte; the inscription's satpoint; no inscription lost to the fee |

The tests write throwaway lock files to `test/out/`, which is git-ignored.

## Inscribe your own copy

The pages are reproducible. At the tag `onchain-v2`, build each one with the library's inscription id (the Vault page
also takes the Unlock page's id, for its link) and you get exactly the bytes that are inscribed:

```sh
cd onchain/unlock && node build.mjs 4d04ae288a0ed438b22739a4fb48538be843e5844c211ec6b530112680ccbf3ei0
cd onchain        && node build.mjs 4d04ae288a0ed438b22739a4fb48538be843e5844c211ec6b530112680ccbf3ei0 5b49adcc6fd6b82225614ac6a047ed7c45d24ffbf0633ba2540ef5e1697cb75fi0
```

| File | SHA-256 |
|---|---|
| `pqsb-vault.js` | `4547d3d9c85d68ed44ed552f7439f50884b7eac6b63db2a07aed4ef650f80133` |
| `onchain/dist/pqsb-vault.html` (v2) | `ff9ac813bfb9cedddb79aee54517add329a2d29b931b87bb56840c3aec61c6f1` |
| `onchain/unlock/dist/pqsb-unlock.html` (v2) | `5f7c852dc8fb5603437036ac4892734d4bb65e3bc9873120524dac0b3091ba51` |

The tag `onchain-v1` reproduces the v1 pages the same way (Vault `11ca5756…`, Unlock `d35adb3b…`).

To inscribe your own, inscribe `pqsb-vault.js` first (`text/javascript`), wait for it to confirm, then build the pages
with its id and inscribe them (`text/html`; Brotli makes them much cheaper). `dev-server.mjs` in each folder serves a
page locally the way ord does.

## In use: PARASITE

[PARASITE](https://harto.es/parasite) is a CC0 collection of 2,330 pieces. Every piece is inscribed directly into its
own PQSB vault (level 80, 1,500 sats of postage) and never touches Taproot unless its owner unlocks it. Each piece
names its vault in its metadata (`Vault`).

## Repository

```
pqsb-vault.js              the library: makes, checks and loads locks (browser ES module and Node)
cli.mjs                    make vaults from the command line
unlock.mjs                 unlock from the command line (drives Espresso's qsb2 and solver)
lockbox.mjs                optional encryption of lock files at rest
onchain/vault.html         the Lock page; build.mjs fills in the library id; dist/ is what is inscribed
onchain/unlock/            the Unlock page: pqsb-unlock.js (transaction, search engines, signing), unlock.html, build.mjs, dist/
solver-windows/            a Windows build script and shim for Espresso's CUDA solver (their source is not included)
test/                      compatibility tests against qsb2
```

## License and credit

Everything in this repository is **CC0 1.0** (see `LICENSE`), except the Pixelify Sans font embedded in the pages,
which is under the SIL Open Font License 1.1. See `NOTICE.md`.

The PQSB scheme and `qsb2` are by Espresso Systems: [github.com/EspressoSystems/PQSB](https://github.com/EspressoSystems/PQSB).
None of their code is copied into this repository.

Made by [Harto](https://harto.es).
