"""T5 (Python side). python -I -B t5_cells.py input.json
input.json: [{scalars: [hex], limits, n}] JS-generated locks. For each scalar, its cell by qsb2's own layout
(p2wsh.Lock.generate: L = predicate.bounds(max D)[1], lo = L + 1, hi = (N-1)/2 - L, width = (hi-lo+1)//n,
spread = width - 2L - 1, s = lo + cell*width + offset with offset < spread). Reports the checks and gap figures."""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, __import__('os').environ['QSB2_REPO'])  # Espresso's implementation-app (see README)
import json
import math
from qsb2 import ecc, predicate as pr

N = ecc.N
locks = json.load(open(sys.argv[1]))
res = dict(locks=[], total=0)
everything, offsets, ascents, asc_expected, asc_var = set(), [], 0, 0.0, 0.0
for d in locks:
    s = [int(x, 16) for x in d['scalars']]; n = d['n']
    L = pr.bounds(max(d['limits']))[1]
    lo, hi = L + 1, (N - 1) // 2 - L
    width = (hi - lo + 1) // n
    spread = width - 2 * L - 1
    cells = [(x - lo) // width for x in s]
    offs = [(x - lo) % width for x in s]
    in_cells = all(lo <= x and 0 <= c < n and o < spread for x, c, o in zip(s, cells, offs))
    perm = sorted(cells) == list(range(n))
    signed = sorted(v for x in s for v in (x, N - x))
    gaps = [b - a for a, b in zip(signed, signed[1:])] + [signed[0] + N - signed[-1]]
    ascents += sum(a < b for a, b in zip(cells, cells[1:])); asc_expected += (n - 1) / 2; asc_var += (n + 1) / 12
    offsets += [o / spread for o in offs]
    everything.update(s); res['total'] += len(s)
    res['locks'].append(dict(n=n, in_cells=in_cells, perm=perm, identity=cells == list(range(n)),
                             min_gap_over_2L=min(gaps) / (2 * L), max_gap_over_2L=max(gaps) / (2 * L),
                             min_gap_ok=min(gaps) > 2 * L, spread_log2=math.log2(spread), width_over_2L=width / (2 * L)))
res['distinct'] = len(everything)
buckets = [0] * 10
for f in offsets: buckets[min(9, int(f * 10))] += 1
exp = len(offsets) / 10
res['offset_buckets'] = buckets
res['offset_chi2'] = sum((b - exp) ** 2 / exp for b in buckets)                 # 9 degrees of freedom
res['ascents'], res['ascents_expected'], res['ascents_sd'] = ascents, asc_expected, math.sqrt(asc_var)
print(json.dumps(res))
