"""T6 (Python side, optional). python -I -B t6_solver.py input.json SOLVER_EXE
input.json: [{file, spk, out}] JS lock files. Each lock is loaded with qsb2 from_json and spent with qsb2 solver.search
on the CUDA solver built (from a copy of the repo's solver/) in pqsb-vault/solver-build; the witness is judged by
model.run (legacy=False) and the relay rules, and must be refused with one satoshi less paid.
The solver's job files go to pqsb-vault/solver-build/tmp (tempfile.tempdir), not to the system temp folder."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, __import__('os').environ['QSB2_REPO'])  # Espresso's implementation-app (see README)
import json
import math
import os
import tempfile
import time
from qsb2 import model, p2wsh_pins, solver
from qsb2.tx import Tx, Input

SOLVER = sys.argv[2]
tempfile.tempdir = os.path.join(os.path.dirname(SOLVER), 'tmp')
os.makedirs(tempfile.tempdir, exist_ok=True)
AMOUNT, PAY = 100_000, 98_000
OUT = {'p2wpkh': b'\x00\x14' + bytes(range(20)), 'p2wsh': b'\x00\x20' + bytes(range(32))}

out = []
for item in json.load(open(sys.argv[1])):
    d = json.load(open(item['file']))
    lock = p2wsh_pins.from_json(d)
    r = dict(file=item['file'], limits=list(lock.D), n=lock.n, k=lock.k, expected_log2=math.log2(lock.owner_tries()))
    fund = Tx(2, 0); fund.inputs.append(Input('ab' * 32, 0)); fund.outputs = [(AMOUNT, bytes.fromhex(item['spk']))]
    tx = Tx(2, 0); tx.inputs.append(Input(fund.txid(), 0)); tx.outputs.append((PAY, OUT[item['out']]))
    t0 = time.time()
    sol, tries, secs = solver.search(lock, tx, AMOUNT, SOLVER)
    r['wall_seconds'], r['solver_seconds'], r['tries_log2'] = round(time.time() - t0, 1), round(secs, 2), math.log2(max(tries, 1))
    r['seq_locktime'] = [tx.inputs[0].sequence, tx.locktime]
    wit = lock.witness(tx, AMOUNT, sol)
    tx.inputs[0].witness = wit
    good, why, _ = model.run(lock.script, wit[:-1], tx, 0, AMOUNT, legacy=False)
    r['accepted'], r['why'], r['relay'] = good, why, model.p2wsh_relay_rules(wit)
    r['T_lengths'] = [len(wit[1 + sum(6 if j < lock.k else 5 for j in range(lock.h - 1, i, -1)) + (1 if i < lock.k else 0)])
                      for i in range(lock.h)]
    bad = Tx(2, tx.locktime); bad.inputs.append(Input(tx.inputs[0].txid, 0, tx.inputs[0].sequence, witness=wit))
    bad.outputs = [(PAY - 1, tx.outputs[0][1])]
    r['minus_one'] = list(model.run(lock.script, wit[:-1], bad, 0, AMOUNT, legacy=False)[:2])
    r['vsize'] = tx.vsize()
    out.append(r)
print(json.dumps(out))
