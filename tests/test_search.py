"""Functional tests for B3 balancing, B4 rewriting, replacement library, and search limits."""
import argparse
from collections import Counter
from itertools import permutations
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

from equivalence.common import ROOT, require, sha
from equivalence.oracles import exhaustive
from equivalence.process import Run
from equivalence.verify import digest
from optimizer.graph import Graph, policy
from optimizer.pipeline import search
from optimizer.rewriting import rewriter
from optimizer.rewriting.library import library
from tests.test_simplification import decode, randomized, stats


def aag(inputs, gates, outputs):
    lines = [f'aag {inputs + len(gates)} {inputs} 0 {len(outputs)} {len(gates)}']
    lines.extend(str(2 * k + 2) for k in range(inputs))
    lines.extend(map(str, outputs))
    lines.extend(f'{2 * (inputs + k + 1)} {a} {b}' for k, (a, b) in enumerate(gates))
    return ('\n'.join(lines) + '\n').encode('ascii')


def chain(n):
    gates = [(2, 4)]
    for i in range(3, n + 1):
        gates.append((2 * (n + len(gates)), 2 * i))
    return aag(n, gates, [2 * (2 * n - 1)])


def base_cases():
    return {
        'chain4': chain(4), 'chain7': chain(7),
        'arrival': aag(7, [(2, 4), (16, 6), (18, 8), (20, 10), (22, 12), (24, 14)], [26, 20, 18]),
        'balanced': aag(4, [(2, 4), (6, 8), (10, 12)], [14]),
        'po-boundary': aag(4, [(2, 6), (10, 4), (12, 8)], [14, 10, 14]),
        'pin-boundary': aag(5, [(2, 6), (12, 4), (14, 8), (12, 11)], [16, 18]),
        'complement': aag(5, [(2, 4), (13, 6), (14, 8), (16, 10)], [18, 19, 18]),
        'repeated': aag(3, [(2, 4), (8, 6), (10, 2)], [12]),
        'dead': aag(5, [(2, 0), (4, 1), (2, 6), (12, 8)], [14, 1, 0, 14]),
        'factor': aag(3, [(2, 4), (2, 6), (9, 11)], [13]),
        'shared-products': aag(3, [(2, 4), (2, 6), (9, 11)], [13, 8, 10]),
        'reuse': aag(3, [(5, 7), (2, 4), (2, 6), (11, 13)], [15, 8]),
        'wires': aag(2, [], [3, 0, 1, 3]), 'budget': chain(4),
        **{f'random-{k}': randomized(k) for k in range(8)},
    }


def rewrite_cases():
    out = base_cases()
    pair = [(2, 4), (2, 5)]
    deep = [(2, 4)] + [(2 * (2 + k) + 1, 2) for k in range(1, 96)]
    out.update({
        'constant-cone': aag(2, [*pair, (6, 8)], [10, 11, 10]),
        'projection': aag(2, [*pair, (7, 9)], [11, 10, 11]),
        'xor': aag(2, [(2, 5), (3, 4), (7, 9)], [11, 10]),
        'multi-consumer': aag(4, [(2, 4), (2, 6), (11, 13), (14, 8), (15, 9)], [17, 18, 15, 14, 15]),
        'deep96': aag(2, deep, [196, 197]),
    })
    return out


def signature(data, index):
    n, outputs, gates = decode(data)
    ids = {i: i for i in range(2 * n + 2)}
    pins, slots = {}, {}
    keys = set()
    for gate, ab in gates.items():
        key = tuple(sorted(ids[lit] for lit in ab))
        node = index.setdefault(key, 2 * (n + 1 + len(index)))
        require(node not in keys, 'noncanonical trial graph')
        keys.add(node)
        ids[gate], ids[gate + 1] = node, node + 1
        for pin in ab:
            v = ids[pin] & ~1
            pins[v] = pins.get(v, 0) + 1
    for lit in outputs:
        v = ids[lit] & ~1
        slots[v] = slots.get(v, 0) + 1
    graph = Graph(data)
    for orig, key in ids.items():
        if orig % 2 == 0:
            require(graph.pins[orig // 2] == pins.get(key, 0) and graph.slots[orig // 2] == slots.get(key, 0),
                    'independent reference accounting')
    return keys, {v for v in keys if pins.get(v, 0) + slots.get(v, 0) > 1}


def check_trials(work, arm, initial, report):
    data = initial
    rows = json.loads((work / 'decisions.json').read_text())
    accepted = 0
    for row in rows:
        require(digest(data) == row['before'], 'stale trial graph')
        if row['decision'] == 'invalid_dependency':
            continue
        candidate = (work / (row['trial'] + '.aag')).read_bytes()
        before, after = stats(data), stats(candidate)
        index = {}
        left, shared = signature(data, index)
        right, _ = signature(candidate, index)
        cost = row['cost']
        gain = before['reachable_ands'] - after['reachable_ands']
        require(cost['newly_reachable'] == len(right - left) and cost['newly_unreachable'] == len(left - right)
                and cost['shared_retained'] == len(right & shared) and row['gain'] == gain and
                after['defined_ands'] == after['reachable_ands'] == cost['reachable_ands'] and
                cost['output_depths'] == after['output_depths'] and digest(candidate) == row['after'],
                'independent cost or depth disagrees')
        good = all(a <= b for a, b in zip(after['output_depths'], before['output_depths']))
        good &= (gain >= 0 and after['output_depths'] != before['output_depths']) if arm == 'b3' else gain > 0
        require((row['decision'] == 'accept') == good, 'independent objective disagrees')
        if good:
            data = candidate
            accepted += 1
    require(report['evaluations'] == len(rows) <= report['limits']['evaluations'] and
            report['work'] <= report['limits']['work'] and accepted == report['accepted'] <= 4 and
            report['sweeps'] <= 4 and digest(data) == report['result_sha256'], 'budget or final identity')
    return rows


def disjunctive_graph(table, order):
    gates = []

    def join(a, b):
        gates.append(tuple(sorted((a, b), reverse=True)))
        return 2 * (3 + len(gates))

    terms = []
    for assignment in range(8):
        if table & (1 << assignment):
            abc = [(2 + 2 * i) ^ (1 - ((assignment >> pos) & 1)) for pos, i in enumerate(order)]
            terms.append(join(join(abc[0], abc[1]), abc[2]))
    if not terms:
        tmp = join(join(2, 4), 6)
        result = join(tmp, tmp ^ 1)
    else:
        result = terms[0]
        for term in terms[1:]:
            result = join(result ^ 1, term ^ 1) ^ 1
    return Graph(aag(3, gates, [result])), result


def scalar_cut(g, root, leaves, row):
    values = {0: False}
    values.update({leaf: bool((row >> i) & 1) for i, leaf in enumerate(leaves)})
    for gate, (a, b) in g.gates.items():
        if gate > root:
            break
        if gate not in values and a // 2 in values and b // 2 in values:
            values[gate] = (values[a // 2] != bool(a % 2)) and (values[b // 2] != bool(b % 2))
    require(root in values, 'independent uncovered path')
    return int(values[root])


def check_library():
    summary = {}
    for width in range(4):
        entries = library(width)
        count = 1 << (1 << width)
        require(set(entries) == set(range(count)), 'missing library functions')
        for table, programs in entries.items():
            require(1 <= len(programs) <= 4 and len(set(programs)) == len(programs), 'candidate diversity cap')
            for prog in programs:
                require(len(prog.steps) <= 64, 'instruction budget')
                for row in range(1 << width):
                    values = [0] + [(row >> j) & 1 for j in range(width)]
                    for a, b in prog.steps:
                        values.append((values[a // 2] ^ (a % 2)) & (values[b // 2] ^ (b % 2)))
                    observed = values[prog.result // 2] ^ (prog.result % 2)
                    require(observed == ((table >> row) & 1), 'independent library row disagreement')
        summary[width] = {'functions': count, 'programs': sum(map(len, entries.values()))}
    require(summary[3] == {'functions': 256, 'programs': 900}, 'three-input library totals changed')
    for table in range(256):
        for order in permutations(range(3)):
            g, output = disjunctive_graph(table, order)
            leaves = (1, 2, 3)
            packed = rewriter.truth(g, output // 2, leaves) ^ (255 if output % 2 else 0)
            for row in range(8):
                expected_row = sum(((row >> i) & 1) << k for k, i in enumerate(order))
                expected = (table >> expected_row) & 1
                require((packed >> row) & 1 == expected == (scalar_cut(g, output // 2, leaves, row) ^ (output % 2)),
                        'permuted truth disagreement')
    constant = Graph(aag(0, [(1, 0)], [2]))
    cuts = rewriter.cut_sets(constant, Counter())
    require(cuts[1] == [(1,), ()] and rewriter.truth(constant, 1, ()) == 0, 'constant frontier')
    return summary


def check_cuts(data):
    g = Graph(data)
    counts = Counter()
    cuts = rewriter.cut_sets(g, counts)
    for root in g.gates:
        retained = cuts[root]
        require(retained[0] == (root,) and len(set(retained)) == len(retained) <= 8, 'cut cap or trivial cut')
        for leaves in retained[1:]:
            require(root not in leaves and tuple(sorted(set(leaves))) == leaves and len(leaves) <= 3, 'cut identity')
            packed = rewriter.truth(g, root, leaves)
            for row in range(1 << len(leaves)):
                require((packed >> row) & 1 == scalar_cut(g, root, leaves, row), 'cut separator or table')
    return counts


def run_diagnostic(folder, arm, original, candidate_bin, trial_bin, limit=64):
    folder.mkdir()
    run = Run(folder)
    source, basic, out = (folder / name for name in ('original.aag', 'b2.aag', 'diagnostic.aag'))
    source.write_bytes(original)
    run.clean(run.process('b2', [candidate_bin, source, basic], 15))
    report = search.search(arm, basic, out, trial_bin, folder, limit)
    check_trials(folder, arm, basic.read_bytes(), report)
    truth = exhaustive(original, out.read_bytes())
    require(truth['status'] == 'EQUIVALENT', f'{arm} diagnostic truth mismatch')
    return report


def check_limits(parent, candidate_bin, trial_bin):
    def run_case(arm, name, data, limits=None):
        folder = parent / f'{arm}-{name}'
        folder.mkdir()
        source, basic, output = (folder / p for p in ('original.aag', 'b2.aag', 'diagnostic.aag'))
        source.write_bytes(data)
        Run.clean(Run(folder).process('basic', [candidate_bin, source, basic], 15))
        with patch.dict(search.LIMITS, limits or {}):
            report = search.search(arm, basic, output, trial_bin, folder, 64)
        require(report['optimization_status'] == 'BUDGET_LIMITED', 'unreported budget ' + name)
        return report

    gates = [(2, 4)] + [(2 * (k + 2) + 1, 2) for k in range(1, 511)]
    oversize = aag(2, gates, [1026])
    for arm in ('b3', 'b4'):
        large = run_case(arm, 'size', oversize)
        require(large['stop'] == 'graph_units' and large['evaluations'] == 0, 'graph budget ignored')
    short = run_case('b3', 'work', chain(7), {'work': 1})
    require(short['stop'] == 'work' and short['evaluations'] == 0, 'work limit ignored')
    bounded = run_case('b3', 'sweep', chain(7), {'sweeps': 1})
    require(bounded['sweeps'] == bounded['accepted'] == 1 and bounded['stop'] == 'accepted_or_sweeps', 'restart limit')
    long_chain = run_case('b3', 'frontier', chain(70))
    require(long_chain['counters']['oversize_regions'] > 0, 'region bound ignored')

    # Policy guards: positional output depth regression, area regression, neutral/negative gain.
    require(policy('b3', 5, [3, 4, 4], 5, [4, 3, 3]) == 'output_depth_regression', 'positional depth guard')
    require(policy('b3', 3, [3, 2], 4, [2, 2]) == 'area_regression', 'area regression guard')
    require(policy('b4', 3, [2, 2], 3, [2, 2]) == 'no_area_gain', 'zero-gain guard')
    require(policy('b4', 3, [2, 2], 4, [2, 2]) == 'no_area_gain', 'negative-gain guard')


def run_suite(build, suffix=''):
    candidate_bin = build / ('aig-candidate' + suffix)
    trial_bin = build / ('aig-trial' + suffix)
    lib_summary = check_library()
    with tempfile.TemporaryDirectory(prefix='aig-search-tests-') as tmp_str:
        tmp = Path(tmp_str)
        b3_dir, b4_dir, lim_dir = tmp / 'b3', tmp / 'b4', tmp / 'limits'
        b3_dir.mkdir()
        b4_dir.mkdir()
        lim_dir.mkdir()

        b3_reports = {}
        for name, data in base_cases().items():
            b3_reports[name] = run_diagnostic(b3_dir / name, 'b3', data, candidate_bin, trial_bin,
                                              0 if name == 'budget' else 64)
        require([stats((b3_dir / name / 'diagnostic.aag').read_bytes())['max_output_depth']
                 for name in ('chain4', 'chain7', 'arrival')] == [2, 3, 4], 'B3 depth obligations failed')
        for name in ('balanced', 'shared-products', 'factor', 'wires', 'dead', 'budget'):
            require(b3_reports[name]['accepted'] == 0 and
                    sha(b3_dir / name / 'diagnostic.aag') == sha(b3_dir / name / 'b2.aag'),
                    'B3 unchanged control ' + name)
        require(b3_reports['budget']['stop'] == 'evaluations', 'B3 budget limit ignored')

        b4_reports = {}
        for name, data in rewrite_cases().items():
            b4_reports[name] = run_diagnostic(b4_dir / name, 'b4', data, candidate_bin, trial_bin,
                                              0 if name == 'budget' else 64)
            check_cuts((b4_dir / name / 'b2.aag').read_bytes())
        for name, area in [('factor', 2), ('reuse', 2), ('shared-products', 3),
                           ('chain4', 3), ('constant-cone', 0), ('projection', 0)]:
            require(b4_reports[name]['metrics']['reachable_ands'] == area, 'B4 rewrite obligation ' + name)
        for name in ('chain4', 'shared-products', 'budget', 'wires'):
            require(sha(b4_dir / name / 'b2.aag') == sha(b4_dir / name / 'diagnostic.aag'),
                    'B4 unchanged control ' + name)
        require(b4_reports['deep96']['counters']['pruned_cuts'] > 0, 'B4 cut cap not exercised')
        require(b4_reports['random-0']['accepted'] >= 2, 'B4 fresh-cut restart absent')
        reused = next(r for r in json.loads((b4_dir / 'reuse/decisions.json').read_text()) if r['decision'] == 'accept')
        require(reused['cost']['reused_instruction_nodes'] >= 1 and reused['gain'] == 2, 'B4 reuse missing')

        # Self-referential trial plan must be rejected as invalid_dependency.
        self_dir = tmp / 'self-ref'
        self_dir.mkdir()
        factor_b2 = b4_dir / 'factor/b2.aag'
        probe = Graph(factor_b2.read_bytes())
        root = max(probe.gates)
        a, b = probe.gates[root]
        (self_dir / 'trial.plan').write_text(f'{root} 2\n{a} {b}\n{2 * root} 2\n{2 * (root + 1)}\n')
        proc = Run(self_dir).process('self', [trial_bin, factor_b2, self_dir / 'trial.plan', self_dir / 'bad.aag'], 5)
        Run.clean(proc)
        require(json.loads(proc['stdout']) == {'invalid_dependency': True} and not (self_dir / 'bad.aag').exists(),
                'self-dependent trial admitted')

        check_limits(lim_dir, candidate_bin, trial_bin)
    return {
        'group': 'search',
        'library': lib_summary,
        'b3_cases': len(b3_reports),
        'b4_cases': len(b4_reports),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, default=ROOT / 'build')
    parser.add_argument('--suffix', default='', help='optional binary suffix such as -san')
    args = parser.parse_args()
    print(json.dumps(run_suite(args.build.resolve(), args.suffix), sort_keys=True))


if __name__ == '__main__':
    main()
