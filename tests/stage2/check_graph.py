"""Stage 2 binary-level controls. Uses Stage 1's independently generated truth columns."""
import argparse
import json
from pathlib import Path
import resource
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import FIX, Runner, aag, assignments, generated, require

SHARING = Path(__file__).with_name('sharing.aag')
ROWS = ('01000110100000101', '01001010000000101', '01010001100000101', '10100001011001100')
SEEDS = (17, 71, 113, 179, 223, 257, 313, 383, 431, 487, 541, 599, 613, 641, 677)


def emitted(run, source, label):
    path = run.path / (label + '.aag')
    run.cli('hash', source, path)
    return path


def summary(arm, i, o, defined, live, depth):
    return (f'{arm} inputs={i} outputs={o} defined_ands={defined} reachable_ands={live} '
            f'unreachable_ands={defined-live} max_output_depth={depth}\n')


def check(run):
    initial = SHARING.read_bytes()
    target = emitted(run, SHARING, 'mixed')
    run.cli('inspect-hash', SHARING, stdout=summary('raw', 3, 17, 16, 14, 3) +
            summary('hashed', 3, 17, 13, 11, 3))
    run.cli('inspect-hash', FIX/'baseline.aag', stdout=summary('raw', 4, 7, 7, 5, 3) +
            summary('hashed', 4, 7, 6, 4, 3))
    for bits in assignments(3):
        run.cli('eval', target, bits, stdout=ROWS[int(bits[:2], 2)] + '\n')
    require(initial == SHARING.read_bytes(), 'source file changed')
    require(target.read_bytes() == emitted(run, target, 'again').read_bytes() ==
            emitted(run, SHARING, 'repeated').read_bytes(), 'non-determinism or failed fixed point')
    run.passed('directed-rows-and-bytes', assignments=8)

    # An alternative linear extension exchanges two independent definitions.
    first = run.file('topo1.aag', aag(2, [6,9], [(2,4),(3,4)]))
    second = run.file('topo2.aag', aag(2, [8,7], [(3,4),(2,4)]))
    f1, f2 = emitted(run, first, 'order1'), emitted(run, second, 'order2')
    require(f1.read_bytes() != f2.read_bytes(), 'first-occurrence numbering')
    for bits, row in zip(assignments(2), ('01','00','01','11')):
        for f in (f1, f2):
            run.cli('eval', f, bits, stdout=row+'\n')
    run.passed('alternate-numbering')

    source = run.file('private-source.aag', initial)
    run.cli('hash', source, source, code=6, diagnostic='[publish]')
    alias = run.path/'alias'
    alias.symlink_to(source)
    run.cli('hash', source, alias, code=6, diagnostic='[publish]')
    old = run.file('old.aag', b'keep')
    run.cli('hash', source, old, code=6, diagnostic='[publish]')
    broken = run.file('invalid.aag', aag(1, [4], []))
    missing = run.path/'must-not-exist.aag'
    run.cli('hash', broken, missing, code=3, diagnostic='[output]')
    race = run.path/'race.aag'
    with ThreadPoolExecutor(2) as pool:
        pending = [pool.submit(subprocess.run, [run.binary, 'hash', source, race], capture_output=True,
                               timeout=10) for _ in range(2)]
        results = [f.result() for f in pending]
    require(sorted(p.returncode for p in results) == [0,6] and race.read_bytes() == target.read_bytes()
            and source.read_bytes() == initial and old.read_bytes() == b'keep' and alias.is_symlink()
            and not missing.exists() and not list(run.path.glob('.stage1-write-*')), 'publication contract')
    run.passed('publication-and-invalid-id')

    for seed in SEEDS:
        width, domain, expected, outputs, edges = generated(seed)
        def literal(edge):
            return 2 * edge[0] + edge[1]
        source = run.file('random.aag', aag(width, list(map(literal, outputs)),
                                            [tuple(map(literal, pair)) for pair in edges]))
        path = emitted(run, source, f'random-{seed}')
        for bits, row in zip(domain, expected):
            run.cli('eval', path, bits, stdout=row+'\n')
        run.passed(f'seed-{seed}', rows=len(domain), raw_ands=len(edges))

    # At all three count caps. One case has zero reuse; the other has one key.
    width, count, output_count = 4096, 65536, 4096
    for name, pairs, defined, depth in (
            ('chain', [(2*(width+j), 1) for j in range(count)], count, count),
            ('repeated', [(2,4) if j % 2 else (4,2) for j in range(count)], 1, 1)):
        slots = [2*(width+count)+1]*output_count
        source = run.file('full.aag', aag(width, slots, pairs))
        start = time.monotonic()
        path = emitted(run, source, 'caps-'+name)
        seconds = time.monotonic()-start
        native_live = count if name == 'chain' else 1
        run.cli('inspect-hash', source, stdout=summary('raw', width, output_count, count, native_live, depth) +
                summary('hashed', width, output_count, defined, defined, depth))
        run.cli('eval', path, '1'*width, stdout='0'*output_count+'\n')
        run.passed('caps-'+name, ands=count, result_ands=defined, output_depth=depth,
                   hash_wall_s=round(seconds, 5), artifact_bytes=path.stat().st_size)
    # Many distinct consumers of one shared gate, each with a separate output.
    spokes = 2047
    hub = 2*(spokes+1)
    gates = [(2,4)] + [(2*k,hub) for k in range(1,spokes+1)]
    source = run.file('hub.aag', aag(spokes, [hub+2*k for k in range(1,spokes+1)], gates))
    start = time.monotonic()
    path = emitted(run, source, 'star')
    run.cli('inspect-hash', source, stdout=''.join(summary(arm, spokes, spokes, spokes+1, spokes+1, 2)
                                                    for arm in ('raw','hashed')))
    run.passed('shared-hub', consumers=spokes, hash_and_inspect_wall_s=round(time.monotonic()-start, 5),
               max_child_rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
               rss_unit='bytes' if sys.platform=='darwin' else 'KiB')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='eda-stage2-tests-') as work:
        runner = Runner(args.binary.resolve(), Path(work))
        check(runner)
        print(json.dumps({'checks':runner.results, 'group':'stage2-cli'}, sort_keys=True))
