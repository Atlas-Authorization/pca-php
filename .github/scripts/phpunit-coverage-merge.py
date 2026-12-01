"""Unions the per-shard PHPUnit coverage of one environment into the exact coverage of the unsharded run.

usage (from the SDK dir): python3 -I phpunit-coverage-merge.py OUT SHARD_DIR...
Every SHARD_DIR holds coverage-xml/ and junit.xml, written by a phpunit-shard.php shard. The shards partition the test files, so the
union of the per-line `covered by` sets is the unsharded set. Self-checks (each fails the job): no test file ran in two shards, and
every tests/**/*Test.php file was given to exactly one part (phpunit.shard.xml); the merged test-case count equals the sum of the shards'.
"""
import copy, glob, os, shutil, sys
import xml.etree.ElementTree as ET


def local(t):
    return t.rsplit('}', 1)[-1]


def kids(e, name):
    return [c for c in e if local(c.tag) == name]


def merge_index(a, b):
    # file/directory entries by name; the totals are not read by Infection (it follows each file's href)
    for c in b:
        if local(c.tag) not in ('project', 'file', 'directory'):
            continue
        m = [x for x in a if local(x.tag) == local(c.tag) and x.get('name') == c.get('name')]
        if not m:
            a.append(copy.deepcopy(c))
        elif local(c.tag) != 'file':
            merge_index(m[0], c)


def merge_file(a, b):
    cov_a, cov_b = kids(a, 'file')[0], kids(b, 'file')[0]
    ca, cb = kids(cov_a, 'coverage'), kids(cov_b, 'coverage')
    if not cb:
        return
    if not ca:
        cov_a.append(copy.deepcopy(cb[0]))
        return
    lines = {l.get('nr'): l for l in kids(ca[0], 'line')}
    for l in kids(cb[0], 'line'):
        if l.get('nr') not in lines:
            ca[0].append(copy.deepcopy(l))
            continue
        have = {c.get('by') for c in kids(lines[l.get('nr')], 'covered')}
        for c in kids(l, 'covered'):
            if c.get('by') not in have:
                lines[l.get('nr')].append(copy.deepcopy(c))
    ca[0][:] = sorted(ca[0], key=lambda l: int(l.get('nr')))


def parse(p):
    for _, e in ET.iterparse(p, events=('start-ns',)):
        ET.register_namespace(*e)
    return ET.parse(p)


def main(out, shards):
    for s in shards:
        for need in ('coverage-xml/index.xml', 'junit.xml', 'phpunit.shard.xml'):
            if not os.path.getsize(os.path.join(s, need)):
                sys.exit(f'::error::{s}/{need} is empty')
    rels = sorted({os.path.relpath(p, os.path.join(s, 'coverage-xml')) for s in shards for p in glob.glob(os.path.join(s, 'coverage-xml', '**', '*.xml'), recursive=True)})
    for rel in rels:
        srcs = [os.path.join(s, 'coverage-xml', rel) for s in shards if os.path.exists(os.path.join(s, 'coverage-xml', rel))]
        dst = os.path.join(out, 'coverage-xml', rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        tree = parse(srcs[0])
        for p in srcs[1:]:
            (merge_index if rel == 'index.xml' else merge_file)(tree.getroot(), parse(p).getroot())
        tree.write(dst, encoding='UTF-8', xml_declaration=True)

    # JUnit: one top-level testsuite per shard, all with the same name (phpunit.xml's); concatenate their children
    trees = [ET.parse(os.path.join(s, 'junit.xml')) for s in shards]
    root = trees[0].getroot()
    top = root.find('testsuite')
    seen = {}
    total = 0
    for k, t in enumerate(trees):
        ts = t.getroot().find('testsuite')
        total += len(list(ts.iter('testcase')))
        for cs in ts.iter('testsuite'):
            f = cs.get('file')
            if f and cs.find('testcase') is not None:
                if f in seen and seen[f] != k:
                    sys.exit(f'::error::{f} ran in shards {seen[f] + 1} and {k + 1}')
                seen[f] = k
        if k:
            for c in list(ts):
                top.append(c)
    top_attrs = ('tests', 'assertions', 'errors', 'failures', 'skipped', 'time')
    for a in top_attrs:
        if top.get(a) is not None:
            top.set(a, str(sum(float(t.getroot().find('testsuite').get(a, 0)) for t in trees)).removesuffix('.0'))
    if root.tag == 'testsuites':
        for a in top_attrs:
            if root.get(a) is not None:
                root.set(a, top.get(a))
    if len(list(top.iter('testcase'))) != total:
        sys.exit('::error::the merged JUnit lost or gained test cases')
    # The partition is checked on the files each part was GIVEN (its phpunit.shard.xml), not on JUnit output: a class that skips
    # itself whole in this environment (setUpBeforeClass) writes no testcase, yet it ran in exactly one part.
    given = {}
    for k, s in enumerate(shards):
        for e in ET.parse(os.path.join(s, 'phpunit.shard.xml')).iter('file'):
            w = e.text.strip()
            if w in given:
                sys.exit(f'::error::{w} was given to parts {given[w] + 1} and {k + 1}')
            given[w] = k
    want = set(glob.glob('tests/**/*Test.php', recursive=True))
    if want - set(given):
        sys.exit('::error::test files given to no part: ' + ', '.join(sorted(want - set(given))))
    if set(given) - want:
        sys.exit('::error::parts were given files that are not test files: ' + ', '.join(sorted(set(given) - want)))
    for f, k in seen.items():  # a file that wrote test cases did so in the part it was given
        w = f[f.rfind('/tests/') + 1:]
        if given.get(w) != k:
            sys.exit(f'::error::{w} wrote test cases in part {k + 1} but was given to part {given.get(w, -1) + 1}')
    trees[0].write(os.path.join(out, 'junit.xml'), encoding='UTF-8', xml_declaration=True)
    print(f'merged {len(shards)} shards: {len(rels)} coverage files, {total} test cases, {len(seen)} test files, each in exactly one shard')


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2:])
