"""T3 (Python side). python -I -B t3_negative.py input.json
input.json: {"files": [{name, json}], "secrets": [{name, scalars, key, limits, pins}], "generate": [{name, limits, n, pins}]}
files: qsb2 p2wsh_pins.from_json on each (a lock.json, possibly damaged).
secrets: qsb2 PinLock(scalars, key, limits, k), i.e. its check_setup, on each secret set.
generate: qsb2 PinLock.generate(limits, n, k) on each layout (the cell-width rule).
Each result: {"name", "ok": bool, "error"}."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, __import__('os').environ['QSB2_REPO'])  # Espresso's implementation-app (see README)
import json
from qsb2 import p2wsh_pins


def attempt(name, fn):
    try:
        fn(); return dict(name=name, ok=True)
    except Exception as e:
        return dict(name=name, ok=False, error=repr(e))


inp = json.load(open(sys.argv[1]))
out = dict(
    files=[attempt(f['name'], lambda f=f: p2wsh_pins.from_json(f['json'])) for f in inp['files']],
    secrets=[attempt(s['name'], lambda s=s: p2wsh_pins.PinLock([int(x, 16) for x in s['scalars']], int(s['key'], 16),
                                                                tuple(s['limits']), s['pins'])) for s in inp['secrets']],
    generate=[attempt(g['name'], lambda g=g: p2wsh_pins.PinLock.generate(tuple(g['limits']), g['n'], g['pins']))
              for g in inp['generate']],
)
print(json.dumps(out))
