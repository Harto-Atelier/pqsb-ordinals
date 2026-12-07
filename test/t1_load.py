"""T1 (Python side): load JS lock files with qsb2 p2wsh_pins.from_json. Run as python -I -B t1_load.py input.json.
input.json: a list of lock.json paths. Prints one JSON line: a result per file."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, __import__('os').environ['QSB2_REPO'])  # Espresso's implementation-app (see README)
import json
from qsb2 import p2wsh_pins, tx

files = json.load(open(sys.argv[1]))
out = []
for f in files:
    d = json.load(open(f))
    try:
        lk = p2wsh_pins.from_json(d)          # rebuilds the script from the secrets, runs check_setup, compares
        level = next((b for b, (D, n, k) in p2wsh_pins.LEVELS.items() if (lk.D, lk.n, lk.k) == (D, n, k)), None)
        out.append(dict(file=f, ok=True, cls=type(lk).__name__, address=tx.p2wsh_address(d['network'], lk.script),
                        ops=lk.ops(), size=len(lk.script), level=level, n=lk.n, k=lk.k, limits=list(lk.D),
                        rejson=p2wsh_pins.to_json(lk, d['network']) == d))
    except Exception as e:
        out.append(dict(file=f, ok=False, error=repr(e)))
print(json.dumps(out))
