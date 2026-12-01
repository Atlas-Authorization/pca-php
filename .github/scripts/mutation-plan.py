#!/usr/bin/env python3
"""Regenerate the generated block of the shard matrix in mutation.yml from the measured mutation cost of every src/ file.

  python3 mutation-plan.py <src dir> <mutation.yml> <mutation-cost.json>          rewrite the block (and SHARDS / the job name)
  python3 mutation-plan.py --check <src dir> <mutation.yml> <mutation-cost.json>  fail when the file is not what the rewrite writes

Files named by a hand-written entry (outside the block: the native-library shards) are left where they are. Every other file of
src/ is packed by cost (mutation-cost.json: thread-minutes per file, measured or estimated) into shards of at most `budget`, one shard job (shard, shard2, ...) per 256 rows; a
file over the budget is cut into ceil(1.25 cost / budget) line slices (infection-slice.py: cuts at method ends), one shard each; mutation-cost.json 'slices' {file: n} forces n slices
for a file whose cost is concentrated in part of it.
Greedy first-fit, largest first, deterministic. A file missing from the cost table fails the plan (measure or estimate it).
"""
import json, math, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from importlib import import_module
cuts = import_module('infection-slice').cuts

BEGIN, END = '          # BEGIN generated plan (scripts/mutation-plan.py)\n', '          # END generated plan\n'

MATRIX_CHUNK = 256  # GitHub's limit of jobs per matrix

def job_blocks(lines):
    start = lines.index('jobs:')
    st = [i for i in range(start, len(lines)) if re.match(r'^  [A-Za-z0-9_-]+:\s*$', lines[i])]
    return {lines[x].strip()[:-1]: (x, st[n + 1] if n + 1 < len(st) else len(lines)) for n, x in enumerate(st)}

def strip_trail(blk):
    blk = list(blk)
    while blk and (blk[-1].strip() == '' or blk[-1].startswith('  #')):
        blk.pop()
    return blk

def main(argv):
    check = argv[0] == '--check'
    src, wf, ct = (pathlib.Path(a) for a in argv[check:3 + check])
    text = wf.read_text()
    table = json.loads(ct.read_text())
    cost, budget = {**table['estimated'], **table['measured']}, table['budget']
    lines = text.split('\n')
    blocks = job_blocks(lines)
    names = sorted((n for n in blocks if re.fullmatch(r'shard\d*', n)), key=lambda n: int(n[5:] or 1))
    s0, e0 = blocks['shard']
    tpl = lines[s0:e0]
    while tpl and (tpl[-1].strip() == '' or tpl[-1].startswith('  #')):
        tpl.pop()
    lb = lines[slice(*blocks[names[-1]])]
    trail = lb[len(strip_trail(lb)):]
    tt = '\n'.join(tpl) + '\n'
    a = tt.index(BEGIN.rstrip('\n'))  # the marker of a later matrix carries a suffix
    b = tt.index(END)
    head, tail = tt[:a], tt[b + len(END):]
    entry = re.compile(r"^ +- \{ shard: (\d+), files: '([^']*)'", re.M)
    hand_rows = [l for l in (head + tail).split('\n') if entry.match(l)]
    hand = {f for m in entry.finditer(head + tail) for f in m.group(2).split(',')}
    last = max((int(m.group(1)) for m in entry.finditer(head + tail)), default=0)
    todo = sorted(f for f in (p.relative_to(src.parent).as_posix() for p in src.glob('**/*.php')) if f not in hand)
    missing = [f for f in todo if f not in cost]
    if missing:
        sys.exit(f'no cost for {missing} in {ct} (measure or estimate them)')
    forced = table.get('slices', {})
    bins = []  # [cost, [files], slice-or-None]
    for f in todo:
        if cost[f] > budget or f in forced:
            # equal-line slices of a file whose cost is not spread evenly over its lines: 25% headroom per slice
            n = forced.get(f) or math.ceil(cost[f] * 1.25 / budget)
            cuts((src.parent / f).read_text().split('\n'), n)  # every slice must be non-empty
            bins += [[cost[f] / n, [f], f'{k}/{n}'] for k in range(1, n + 1)]
    for f in sorted((f for f in todo if cost[f] <= budget and f not in forced), key=lambda f: (-cost[f], f)):
        x = next((x for x in bins if x[2] is None and x[0] + cost[f] <= budget), None)
        if x is None:
            x = [0, [], None]
            bins.append(x)
        x[0] += cost[f]
        x[1].append(f)
    rows = []
    for i, (c, fs, sl) in enumerate(sorted(bins, key=lambda x: (sorted(x[1])[0], int((x[2] or '0/1').split('/')[0]))), last + 1):
        rows.append(f"          - {{ shard: {i}, files: '{','.join(sorted(fs))}'{f", slice: '{sl}'" if sl else ''} }}")
    total = last + len(bins)
    # GitHub runs at most 256 jobs per matrix: one shard job per 256 rows (shard, shard2, ...), the hand rows in the first
    room = [MATRIX_CHUNK - len(hand_rows)] + [MATRIX_CHUNK] * (len(rows) // MATRIX_CHUNK + 1)
    chunks, i = [], 0
    for r in room:
        if i >= len(rows):
            break
        chunks.append(rows[i:i + r])
        i += r
    shards = ['shard'] + [f'shard{n + 1}' for n in range(1, len(chunks))]
    par = max(1, 24 // len(chunks))  # about 24 runners per repo in all, however many shard jobs there are
    gen = []
    for n, ch in enumerate(chunks):
        h = head if n == 0 else '\n'.join(l for l in head.split('\n') if not entry.match(l)) + ('\n' if head.endswith('\n') else '')
        h = re.sub(r'max-parallel: \d+', f'max-parallel: {par}', h, count=1).replace('  shard:\n', f'  {shards[n]}:\n', 1)
        t = tail if n == 0 else '\n'.join(l for l in tail.split('\n') if not entry.match(l))
        mark = BEGIN if len(chunks) == 1 else BEGIN.rstrip('\n') + f' (matrix {n + 1} of {len(chunks)})\n'
        blk = h + mark + '\n'.join(ch) + '\n' + END + t
        gen.append(blk.rstrip('\n').split('\n'))
    out = lines[:s0]
    for n, g in enumerate(gen):
        out += ([''] if n else []) + g
    out += trail + lines[blocks[names[-1]][1]:]
    new = '\n'.join(out)
    new = re.sub(r"\bshard(?:, shard\d+)*(?=, winshard)", ', '.join(shards), new)
    new = re.sub(r"SHARDS: '\d+'", f"SHARDS: '{total}'", new, count=1)
    new = re.sub(r"shard \$\{\{ matrix.shard \}\}/\d+ \(", f"shard ${{{{ matrix.shard }}}}/{total} (", new)
    if check:
        if new != text:
            sys.exit('mutation.yml is not what mutation-plan.py generates')
        print(f'plan ok: {total} shards in {len(shards)} shard job(s)')
        return
    wf.write_text(new)
    print(f'{len(bins)} generated shard(s), {total} in all, {len(shards)} shard job(s) ({", ".join(shards)}), largest {max(x[0] for x in bins):.0f} of budget {budget}')

main(sys.argv[1:])
