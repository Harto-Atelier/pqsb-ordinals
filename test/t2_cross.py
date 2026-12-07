"""T2 (Python side). python -I -B t2_cross.py input.json
input.json: {"forward": [{scalars, key, limits, pins, network}], "reverse": {"count": N, "test": M}}
forward: each JS secret set goes into qsb2 PinLock(scalars, key, limits, k); returns the public parts.
reverse: N locks from PinLock.level over the levels (and M with test=True), with their secrets and public parts."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, __import__('os').environ['QSB2_REPO'])  # Espresso's implementation-app (see README)
import json
from qsb2 import p2wsh_pins, tx

NETS = ['main', 'test', 'signet', 'regtest']


def public(lk, network):
    return dict(script=lk.script.hex(), coms=[c.hex() for c in lk.coms], openings=[o.hex() for o in lk.openings],
                pub=lk.pub.hex(), address=tx.p2wsh_address(network, lk.script), ops=lk.ops(),
                tags=[t.hex() for t in lk.tags])


inp = json.load(open(sys.argv[1]))
fwd = []
for d in inp['forward']:
    try:
        lk = p2wsh_pins.PinLock([int(x, 16) for x in d['scalars']], int(d['key'], 16), tuple(d['limits']), d['pins'])
        fwd.append(dict(ok=True, **public(lk, d['network'])))
    except Exception as e:
        fwd.append(dict(ok=False, error=repr(e)))
rev = []
levels = sorted(p2wsh_pins.LEVELS)
for i in range(inp['reverse']['count'] + inp['reverse']['test']):
    test = i >= inp['reverse']['count']
    bits = levels[i % len(levels)] if not test else 80
    net = NETS[i % len(NETS)]
    lk = p2wsh_pins.PinLock.level(bits, test=test)
    rev.append(dict(level=None if test else bits, network=net, json=p2wsh_pins.to_json(lk, net), **public(lk, net)))
print(json.dumps(dict(forward=fwd, reverse=rev)))
