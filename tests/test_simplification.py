"""Independent graph checks and deterministic fixtures for B2 Boolean simplification."""
import argparse
from itertools import product
import json
from pathlib import Path
import random
import tempfile

from equivalence.common import ROOT, require
from equivalence.oracles import exhaustive
from equivalence.process import Run


def aag(n, outputs, gates=()):
    return ('\n'.join([f'aag {n + len(gates)} {n} 0 {len(outputs)} {len(gates)}',
                       *(str(2*k) for k in range(1, n+1)), *map(str, outputs),
                       *(f'{2*(n+k)} {a} {b}' for k, (a, b) in enumerate(gates, 1))]) + '\n').encode()


def decode(data):
    head, *rows = data.decode('ascii').splitlines()
    tag, maximum, n, latches, width, size = head.split()
    n, width, size = map(int, (n, width, size))
    require(tag == 'aag' and int(maximum) == n + size and latches == '0' and width > 0, 'invalid header')
    require(len(rows) == n + width + size, 'wrong record count')
    require([int(r) for r in rows[:n]] == list(range(2, 2*n+1, 2)), 'non-dense inputs')
    outputs = [int(row) for row in rows[n:n+width]]
    require(all(0 <= lo < 2*(n+size+1) for lo in outputs), 'undefined output')
    gates = {}
    for k, row in enumerate(rows[n+width:], n+1):
        gate, *pins = map(int, row.split())
        require(gate == 2*k and len(pins) == 2 and all(0 <= pin < gate for pin in pins), 'invalid fanin')
        gates[gate] = tuple(pins)
    return n, outputs, gates


def scalar(data, assignment):
    n, outputs, gates = decode(data)
    require(len(assignment) == n, 'scalar assignment width')
    literals = {0: False, 1: True}
    for k, bit in enumerate(assignment, 1):
        literals[2*k] = bit == '1'
        literals[2*k+1] = bit == '0'
    for gate, (a, b) in gates.items():
        literals[gate] = literals[a] and literals[b]
        literals[gate+1] = not literals[gate]
    return ''.join('1' if literals[p] else '0' for p in outputs)


def stats(data):
    n, outputs, gates = decode(data)
    depths = dict.fromkeys(range(0, 2*n+1, 2), 0)
    for gate, pins in gates.items():
        depths[gate] = 1 + max(depths[p & ~1] for p in pins)
    stack = [p & ~1 for p in outputs]
    reached = set()
    while stack:
        gate = stack.pop()
        if gate in gates and gate not in reached:
            reached.add(gate)
            stack.extend(p & ~1 for p in gates[gate])
    by_output = [depths[p & ~1] for p in outputs]
    return dict(inputs=n, outputs=len(outputs), defined_ands=len(gates), reachable_ands=len(reached),
                max_output_depth=max(by_output), output_depths=by_output)


def chain(length):
    # Alternate between an irreducible step and an identity on its predecessor.
    gates = [(2, 4)]
    for last in range(6, 2*(length+2), 2):
        gates.append((last, 1 if len(gates) % 2 else 2))
    return aag(2, [2*(2+length), 3], gates)


def fixtures():
    arms = {
        'r1': aag(2, [6, 7], [(3, 0)]),
        'r2': aag(2, [6, 7], [(3, 1)]),
        'r3': aag(2, [6, 7], [(3, 3)]),
        'r4': aag(2, [6, 7], [(3, 2)]),
        'constant': aag(0, [2, 3, 4, 5, 6, 7, 8, 9, 0, 1], [(0, 0), (1, 0), (1, 1), (0, 1)]),
        'hand': aag(3, [8, 10, 12, 15, 16, 16, 17, 1, 0],
                    [(2, 0), (3, 1), (4, 4), (4, 5), (10, 12)]),
        'shared': aag(4, [10, 12, 14, 16, 12, 29],
                      [(2, 4), (10, 6), (10, 0), (12, 11), (3, 6), (4, 2),
                       (6, 5), (22, 1), (2, 6), (26, 0)]),
        'cascade': aag(3, [8, 9, 10, 11, 12, 13, 14, 16, 18, 20, 21],
                       [(1, 3), (8, 2), (11, 4), (12, 4), (14, 5), (8, 4), (3, 12)]),
        'duplicates': aag(3, [8, 10, 11, 12], [(2, 4), (4, 2), (10, 7)]),
        'irreducible': aag(3, [8, 10, 13], [(4, 2), (6, 4), (10, 8)]),
        'unused': aag(2, [2, 3, 1]),
        'deep': chain(1536),
    }
    for key in ('r1', 'r2', 'r3', 'r4'):
        n, outputs, gates = decode(arms[key])
        arms[key+'-reverse'] = aag(n, outputs, [pin[::-1] for pin in gates.values()])
    return arms


def randomized(seed):
    rng = random.Random(30041 + seed)
    n = rng.randint(0, 6)
    size = rng.randint(0, 48)
    gates = []
    for k in range(n+1, n+size+1):
        start = 2 if seed % 3 == 0 and n else 0
        pair = tuple(rng.randrange(start, 2*k) for unused in range(2))
        if seed % 3 == 1 and k % 5 == 0:
            a, _ = pair
            pair = (a, rng.choice((0, 1, a, a ^ 1)))
        gates.append(pair)
    return aag(n, [rng.randrange(2*(n+size+1)) for unused in range(rng.randint(1, 10))], gates)


def require_normal(data, elementary=False):
    _, _, gates = decode(data)
    keys = list(gates.values())
    require(all(a >= b for a, b in keys) and len(set(keys)) == len(keys), 'unnormalized or duplicate pair')
    if elementary:
        require(all(b > 1 and a != b and (a ^ b) != 1 for a, b in keys), 'surviving elementary redex')


def metric_check(report, name, artifact):
    require(report[name] == stats(artifact), 'structural metric mismatch for ' + name)


def basic_case(folder, original, builder, verifier, *, repeat=False, bounded=True):
    folder.mkdir()
    run = Run(folder)
    source, b1, pre, b2 = (folder / name for name in ('original.aag', 'b1.aag', 'pre.aag', 'b2.aag'))
    source.write_bytes(original)
    run.clean(run.process('hash', [verifier, 'hash', source, b1], 12))
    diagnostic = run.process('construct', [builder, source, b2], 15)
    run.clean(diagnostic)
    report = json.loads(diagnostic['stdout'])
    pre_proc = run.process('keep-dead', [builder, source, pre, '--keep-dead'], 15)
    run.clean(pre_proc)
    pre_report = json.loads(pre_proc['stdout'])
    require(pre_report['emitted'] == 'b2_pre_cleanup' and report['emitted'] == 'b2' and
            report['status'] == pre_report['status'] == 'UNVERIFIED', 'incorrect diagnostic status')
    del pre_report['emitted']
    require(pre_report == {k: v for k, v in report.items() if k != 'emitted'}, 'inconsistent diagnostics')
    hashed, before, after = (path.read_bytes() for path in (b1, pre, b2))
    require(source.read_bytes() == original, 'source changed')
    require_normal(hashed)
    require_normal(before, elementary=True)
    require_normal(after, elementary=True)
    for arm, artifact in zip(('b0', 'b1', 'b2_pre_cleanup', 'b2'), (original, hashed, before, after)):
        metric_check(report, arm, artifact)
    b0, mid, pre_stats, post = (report[arm] for arm in ('b0', 'b1', 'b2_pre_cleanup', 'b2'))
    for metric in ('inputs', 'outputs'):
        require(b0[metric] == mid[metric] == pre_stats[metric] == post[metric], 'interface changed: ' + metric)
    require(b0['output_depths'] == mid['output_depths'] and all(x <= y for x, y in
            zip(pre_stats['output_depths'], mid['output_depths'])) and
            post['output_depths'] == pre_stats['output_depths'], 'unexpected per-output depth')
    require(b0['defined_ands'] >= mid['defined_ands'] >= pre_stats['defined_ands'] >= post['defined_ands'] and
            b0['reachable_ands'] >= mid['reachable_ands'] >= pre_stats['reachable_ands'] ==
            post['reachable_ands'] == post['defined_ands'], 'AND-count monotonicity or compaction')
    require(b0['defined_ands'] - b0['reachable_ands'] - mid['defined_ands'] + mid['reachable_ands'] ==
            report['b1_dead_coalesced'], 'B1 dead merge attribution')
    cleanup = report['cleanup']
    require(cleanup['removed'] == cleanup['dead_only_origins'] + cleanup['newly_dead'] ==
            pre_stats['defined_ands'] - post['defined_ands'], 'compaction accounting')
    require(pre_stats['defined_ands'] + sum(report['rules'].values()) + report['b2_keys_coalesced'] ==
            mid['defined_ands'], 'B2 construction accounting')
    if repeat:
        second = folder/'repeat.aag'
        run.clean(run.process('repeat', [builder, source, second], 15))
        require(second.read_bytes() == after, 'nondeterministic serialization')
    truth = {}
    if bounded:
        for arm, values in (('b1', hashed), ('b2_pre_cleanup', before), ('b2', after)):
            truth[arm] = exhaustive(original, values)
            require(truth[arm]['status'] == 'EQUIVALENT', 'independent truth columns disagree')
    return {'metrics': report, 'truth': truth}


def graph_cases(folder, builder, verifier):
    folder.mkdir()
    fixed = fixtures()
    rows = {name: basic_case(folder/name, data, builder, verifier, repeat=True) for name, data in fixed.items()}
    for seed in range(32):
        name = f'random-{seed:02}'
        rows[name] = basic_case(folder/name, randomized(seed), builder, verifier, repeat=seed < 4)
    duplicate_heavy = aag(2, [2*(65536+2)], [(2, 4)]*65536)
    rows['gate-limit'] = basic_case(folder/'gate-limit', duplicate_heavy, builder, verifier, bounded=False)
    require(rows['gate-limit']['metrics']['b2']['defined_ands'] == 1, 'duplicate-heavy boundary')
    interface = aag(4096, [0, 1, 8192, 8193]*1024)
    rows['interface-limit'] = basic_case(folder/'interface-limit', interface, builder, verifier, bounded=False)
    require(rows['interface-limit']['metrics']['b2']['outputs'] == 4096, 'interface boundary')
    rejected = folder/'over-limit.aag'
    rejected.write_bytes(duplicate_heavy.replace(b'aag 65538 2 0 1 65536', b'aag 65539 2 0 1 65537', 1))
    failed = Run(folder).process('over-limit', [builder, rejected, folder/'forbidden.aag'], 15)
    require(failed['state'] == 'EXITED' and failed['exit'] == 5 and not (folder/'forbidden.aag').exists(),
            'profile limit failed closed')

    for k in range(1, 5):
        key = f'r{k}'
        for name in (key, key+'-reverse'):
            metrics = rows[name]['metrics']
            require(metrics['b1']['defined_ands'] == 1 and metrics['b2']['defined_ands'] == 0 and
                    metrics['rules'] == {f'R{j}': int(j == k) for j in range(1, 5)}, 'rule selection for ' + name)
    require(rows['constant']['metrics']['rules'] == dict(R1=2, R2=1, R3=0, R4=0), 'overlap precedence')
    require(rows['hand']['metrics']['b0']['defined_ands'] == rows['hand']['metrics']['b1']['defined_ands'] == 5 and
            rows['hand']['metrics']['b2']['defined_ands'] == 1, 'identity-only fixture')
    require(rows['duplicates']['metrics']['b0']['defined_ands'] == 3 and
            rows['duplicates']['metrics']['b1']['defined_ands'] == rows['duplicates']['metrics']['b2']['defined_ands'] == 2
            and not any(rows['duplicates']['metrics']['rules'].values()), 'hash-only fixture')
    require(rows['irreducible']['metrics']['b0'] == rows['irreducible']['metrics']['b2'] and
            (folder/'irreducible/original.aag').read_bytes() == (folder/'irreducible/b2.aag').read_bytes(),
            'negative control without opportunities')
    require(rows['shared']['metrics']['cleanup'] == dict(removed=3, dead_only_origins=2, newly_dead=1) and
            rows['shared']['metrics']['b1_dead_coalesced'] == 1, 'shared/dead attribution')
    require(rows['cascade']['metrics']['rules'] == dict(R1=0, R2=2, R3=1, R4=2) and
            rows['cascade']['metrics']['b2_keys_coalesced'] == 1, 'cascading identities and new duplicate')
    for bits in map(''.join, product('01', repeat=3)):
        a, b, _ = (bit == '1' for bit in bits)
        expected = '0' + str(int(not a)) + str(int(b)) + '1' + str(int(not a and b))*2
        expected += str(int(a or not b)) + '10'
        for file in ('original.aag', 'b2.aag'):
            require(scalar((folder/'hand'/file).read_bytes(), bits) == expected, 'independent hand truth tuple')

    # Independently enumerate every semantic valuation for the four contracts.
    for x in (False, True):
        require((x and False) is False and (False and x) is False, 'R1 truth')
        require((x and True) == x and (True and x) == x, 'R2 truth')
        require((x and x) == x and (x and not x) is False and (not x and x) is False, 'R3/R4 truth')
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, default=ROOT / 'build')
    parser.add_argument('--suffix', default='', help='optional binary suffix such as -san')
    args = parser.parse_args()
    build = args.build.resolve()
    builder = build / ('aig-candidate' + args.suffix)
    verifier = build / ('aigtool' + args.suffix)
    with tempfile.TemporaryDirectory(prefix='aig-simplify-tests-') as tmp:
        rows = graph_cases(Path(tmp) / 'cases', builder, verifier)
    print(json.dumps({
        'group': 'simplification',
        'cases': len(rows),
        'exhaustive_pairs': sum(len(r['truth']) for r in rows.values()),
    }, sort_keys=True))


if __name__ == '__main__':
    main()
