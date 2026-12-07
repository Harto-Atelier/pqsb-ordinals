"""T4 (Python side). python -I -B t4_spend.py input.json
input.json: [{file, spk, out}] JS-written lock files at test limits, the JS scriptPubKey, the output kind (p2wpkh|p2wsh).
Each lock is loaded with qsb2 from_json, funded by a made-up transaction paying the JS scriptPubKey, then spent as
tests/run.py and tests/pins.py do it: one input, one output, version 2; the lock's own Python search finds the solution,
lock.witness builds the witness, and qsb2 model.run(script, witness[:-1], tx, 0, amount, legacy=False) and
model.p2wsh_relay_rules judge it. Then the same witness with the output changed by one satoshi, etc., must be refused."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, __import__('os').environ['QSB2_REPO'])  # Espresso's implementation-app (see README)
import hashlib
import json
import math
import time
from qsb2 import model, p2wsh_pins
from qsb2.tx import Tx, Input

AMOUNT, PAY = 100_000, 98_000
OUT = {'p2wpkh': b'\x00\x14' + bytes(range(20)), 'p2wsh': b'\x00\x20' + bytes(range(32))}


def run(lock, tx, wit, amount=AMOUNT):
    return model.run(lock.script, wit[:-1], tx, 0, amount, legacy=False)


def variant(tx, wit, value=None, locktime=None, sequence=None):
    t = Tx(2, tx.locktime if locktime is None else locktime)
    t.inputs.append(Input(tx.inputs[0].txid, tx.inputs[0].vout, tx.inputs[0].sequence if sequence is None else sequence, witness=wit))
    t.outputs = [(tx.outputs[0][0] if value is None else value, tx.outputs[0][1])]
    return t


out = []
for item in json.load(open(sys.argv[1])):
    r = dict(file=item['file'], out=item['out'])
    d = json.load(open(item['file']))
    lock = p2wsh_pins.from_json(d)
    r['layout'] = [list(lock.D), lock.n, lock.k]
    r['spk_matches'] = bytes.fromhex(item['spk']) == b'\x00\x20' + hashlib.sha256(lock.script).digest()
    fund = Tx(2, 0); fund.inputs.append(Input('aa' * 32, 0)); fund.outputs = [(AMOUNT, bytes.fromhex(item['spk']))]
    tx = Tx(2, 0); tx.inputs.append(Input(fund.txid(), 0)); tx.outputs.append((PAY, OUT[item['out']]))
    t0 = time.time()
    sol, tries = lock.search(tx, AMOUNT)
    r['tries'], r['search_seconds'] = tries, round(time.time() - t0, 2)
    r['expected_tries'] = round(lock.owner_tries(), 1)
    if not sol:
        r['found'] = False; out.append(r); continue
    r['found'] = True
    wit = lock.witness(tx, AMOUNT, sol)
    tx.inputs[0].witness = wit
    r['left'], r['cutoff'] = lock.left, lock.cutoff
    r['witness_items'] = len(wit)
    r['witness_script_is_lock'] = wit[-1] == lock.script
    good, why, peak = run(lock, tx, wit)
    r['accepted'], r['why'], r['peak'] = good, why, peak
    r['relay'] = model.p2wsh_relay_rules(wit)
    r['vsize'], r['vsize_bound'] = tx.vsize(), lock.spend_vsize(OUT[item['out']])
    r['seq_locktime'] = [tx.inputs[0].sequence, tx.locktime]
    refusals = {
        'output -1 sat': run(lock, variant(tx, wit, value=PAY - 1), wit),
        'output +1 sat': run(lock, variant(tx, wit, value=PAY + 1), wit),
        'input amount -1 sat': run(lock, tx, wit, AMOUNT - 1),
        'locktime +1': run(lock, variant(tx, wit, locktime=tx.locktime + 1), wit),
        'sequence +1': run(lock, variant(tx, wit, sequence=tx.inputs[0].sequence + 1), wit),
    }
    w = list(wit); w[1] = w[1][:-2] + bytes([w[1][-2] ^ 1, w[1][-1]])
    refusals['T of the last position (8) changed'] = run(lock, tx, w)
    w = list(wit); w[0] = w[0][:-2] + bytes([w[0][-2] ^ 1, w[0][-1]])
    refusals['last signature changed'] = run(lock, tx, w)
    r['refusals'] = {k: [v[0], v[1]] for k, v in refusals.items()}
    out.append(r)
print(json.dumps(out))
