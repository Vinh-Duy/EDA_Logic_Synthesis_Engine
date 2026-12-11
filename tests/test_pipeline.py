"""Functional tests for the B5 combined scheduler, trajectory auditing, and size boundaries."""
import argparse
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path
import sys
import tempfile

from equivalence.common import ROOT, load_json, require, sha
from equivalence.oracles import exhaustive
from equivalence.process import Run
from optimizer import balancing
from optimizer.graph import Graph
from optimizer.pipeline.scheduler import Limits, Search
from optimizer.rewriting import rewriter
from tests.test_search import aag, base_cases, signature
from tests.test_simplification import stats


def small_cases():
    old = base_cases()
    gates, outputs = [], []
    for i in range(4):
        a, b, c = 6 * i + 2, 6 * i + 4, 6 * i + 6
        x = 2 * (13 + len(gates))
        gates.extend([(a, b), (a, c), (x + 1, x + 3)])
        outputs.append(x + 5)
    return {
        'four-factors': aag(12, gates, outputs),
        **{name: old[name] for name in ('chain4', 'balanced', 'factor', 'shared-products', 'reuse', 'complement', 'dead')},
        'balance-exposes-rewrite': aag(6, [(2, 6), (14, 10), (16, 4), (2, 4), (8, 12), (20, 22), (19, 25)], [27]),
        'rewrite-exposes-balance': aag(4, [(2, 4), (10, 6), (12, 8), (12, 3)], [14, 16]),
        'constants': aag(0, [], [0, 1, 0]),
        'mixed-depth': aag(4, [(2, 4), (6, 8), (10, 12), (10, 6), (16, 8)], [14, 18, 18]),
    }


def size_cases():
    def padded(n):
        return aag(n, [(2, 4), (2, 6), (2 * n + 3, 2 * n + 5)], [2 * n + 7])

    chain = [(2, 4)] + [(2 * (2 + k) + 1, 2) for k in range(1, 509)]
    return {
        'interface-511': padded(507),
        'interface-512': padded(508),
        'interface-513': padded(509),
        'deep-512': aag(2, chain, [1022]),
        'wide-512': aag(256, [(4 * k + 2, 4 * k + 4) for k in range(128)], [2 * (257 + k) for k in range(128)]),
        'shared-513': aag(3, [(2, 4), (2, 6), (9, 11)], [13, 8, 10] * 169),
    }


def pipeline_cases():
    fixtures = {name: (data, Limits()) for name, data in {**small_cases(), **size_cases()}.items()}
    raw = small_cases()
    for key, name, limits in (
        ('zero', 'chain4', Limits(evaluations=0)),
        ('between', 'chain4', Limits(evaluations=1)),
        ('during', 'balance-exposes-rewrite', Limits(evaluations=3)),
        ('no-round', 'factor', Limits(rounds=0)),
        ('one-round', 'rewrite-exposes-balance', Limits(rounds=1)),
        ('untried', 'chain4', Limits(work=1)),
        ('cut-admission', 'factor', Limits(cut_pairs=191)),
        ('smaller-size', 'factor', Limits(graph_units=6)),
    ):
        fixtures[key] = (raw[name], limits)
    return fixtures


def metrics_match(data, measured):
    ref = stats(data)
    require(all(measured[k] == v for k, v in ref.items()) and
            measured['sum_output_depth'] == sum(ref['output_depths']), 'independent structural metrics')


def audit_search(folder, initial, output, report):
    trace = load_json(folder / 'decisions.json')
    require(sha(folder / 'decisions.json') == report['decisions_sha256'], 'trace identity')
    current = initial
    metrics_match(current.read_bytes(), report['before'])
    require(sha(current) == report['b2_sha256'], 'initial identity')
    index = 0
    total = Counter()
    sequence = []
    passes = report['passes']
    limits = report['limits']
    for pos, visit in enumerate(passes):
        if pos >= 2 and pos % 2 == 0:
            require(any(v['counts'].get('accepted', 0) for v in passes[pos - 2:pos]), 'continued no-progress round')
        kind = ('balance', 'rewrite')[pos % 2]
        rnd = 1 + pos // 2
        require((visit['mechanism'], visit['round'], visit['start']) == (kind, rnd, sha(current)), 'pass order or generation')
        data = current.read_bytes()
        old = stats(data)
        g = Graph(data)
        proposals = (balancing.proposals if kind == 'balance' else rewriter.proposals)(g, Counter())
        counts = Counter(visit['counts'])
        require(counts['evaluations'] == counts['accepted'] + counts['rejected'] and counts['accepted'] <= 1
                and counts['constructed'] == counts['evaluations'] + counts['untried_plans'], 'pass trial counts')
        if kind == 'rewrite' and visit['end'] != 'cut_pairs':
            cut_sets = rewriter.cut_sets(g, Counter())
            require(counts['cut_pairs'] == sum(len(cut_sets[a // 2]) * len(cut_sets[b // 2]) for a, b in g.gates.values()),
                    'actual pair ledger')
        accepted_work = rejected_work = accepted = materialized = 0
        for evaluation in range(counts['evaluations']):
            row = trace[index]
            tag = f'trial-{index:03d}'
            plan = next(proposals)
            require(row['trial'] == tag and row['before'] == sha(current) and row['root'] == plan.root
                    and (folder / (tag + '.plan')).read_text() == plan.encode()
                    and (row['round'], row['mechanism']) == (rnd, kind), 'candidate enumeration or generation')
            charge = 6 * (1 + g.units + len(plan.steps))
            require(charge == row['charge'], 'trial debit')
            proc = load_json(folder / (tag + '.process.json'))
            require(proc['exit'] == 0 and proc['state'] == 'EXITED' and json.loads(proc['stdout']) == row['cost'],
                    'missing native evaluation')
            trial = folder / (tag + '.aag')
            if row['cost'].get('invalid_dependency'):
                require(not trial.exists() and row['decision'] == 'invalid_dependency', 'cyclic trial')
                rejected_work += charge
            else:
                materialized += 1
                trial_bytes = trial.read_bytes()
                after = stats(trial_bytes)
                cost = row['cost']
                refs = {}
                left, shared = signature(data, refs)
                right, _ = signature(trial_bytes, refs)
                require((cost['newly_reachable'], cost['newly_unreachable'], cost['shared_retained']) ==
                        (len(right - left), len(left - right), len(right & shared)), 'structural set differences')
                require(after['defined_ands'] == after['reachable_ands'] == cost['reachable_ands']
                        and after['output_depths'] == cost['output_depths'] and sha(trial) == row['after'], 'trial cost')
                before_n, after_n = old['reachable_ands'], after['reachable_ands']
                ds, dt = old['output_depths'], after['output_depths']
                require(len(ds) == len(dt) and old['inputs'] == after['inputs'], 'trial interface')
                good = after_n <= before_n and all(t <= s for s, t in zip(ds, dt))
                good &= (dt != ds) if kind == 'balance' else (after_n < before_n)
                require(good == (row['decision'] == 'accept'), 'positional objective')
                if old['inputs'] <= 12:
                    require(exhaustive(data, trial_bytes)['status'] == 'EQUIVALENT', 'trial truth')
                if good:
                    require((after_n, sum(dt)) < (before_n, sum(ds)) and evaluation == counts['evaluations'] - 1,
                            'progress or first improvement')
                    current = trial
                    accepted_work += charge
                    accepted += 1
                    sequence.append([rnd, kind, row['root'], row['after']])
                else:
                    rejected_work += charge
            index += 1
        if visit['end'] == 'scanned':
            require(next(proposals, None) is None, 'incomplete sweep')
        if visit['end'] == 'work':
            next_plan = next(proposals)
            charge = 6 * (1 + g.units + len(next_plan.steps))
            require(counts['untried_charge'] == charge and total['work'] + accepted_work + rejected_work + charge
                    > limits['work'], 'premature reconstruction stop')
        require((counts['accepted'], counts['work'], counts['accepted_work'], counts['rejected_work'],
                 counts['kernel_analyses'], counts['candidate_metric_reads']) ==
                (accepted, accepted_work + rejected_work, accepted_work, rejected_work, 3 * materialized, materialized)
                and visit['incumbent'] == sha(current), 'per-pass ledger')
        total.update(counts)
    require(len(list(folder.glob('trial-*.process.json'))) == index, 'unreported native search work')
    require(total == Counter(report['totals']) and len(trace) == index == total['evaluations']
            and current.read_bytes() == output.read_bytes() and sha(output) == report['result_sha256']
            and report['improvement'] == bool(sequence), 'trajectory or final incumbent')
    metrics_match(output.read_bytes(), report['after'])
    cap = dict(evaluations=limits['evaluations'], work=limits['work'], rounds=limits['rounds'],
               accepted=4, cut_pairs=limits['cut_pairs'])
    used = {k: ((len(passes) + 1) // 2 if k == 'rounds' else total[k]) for k in cap}
    require(cap == report['configured'] and used == report['used'] and
            report['remaining'] == {k: cap[k] - used[k] for k in cap} and
            all(used[k] <= cap[k] for k in cap), 'shared budget')
    require(report['overhead'] == dict(rounds=used['rounds'], passes=len(passes), b2_metric_reads=1,
                                      final_incumbent_reads=1, trajectories=1), 'scheduler overhead')
    stop = report['reason']
    if stop == 'graph_units':
        require(Graph(initial.read_bytes()).units > limits['graph_units'] and not passes and
                report['termination'] == 'UNSUPPORTED_ADVANCED_SIZE', 'size classification')
    elif stop == 'no_progress_round':
        require(report['termination'] == 'CONVERGED' and len(passes) >= 2 and len(passes) % 2 == 0
                and [v['end'] for v in passes[-2:]] == ['scanned', 'scanned'], 'false convergence')
    else:
        require(report['termination'] == 'BUDGET_LIMITED', 'limited classification')
        if stop in ('rounds', 'accepted', 'evaluations'):
            require(used[stop] == cap[stop], 'premature stop')
        elif stop in ('pruned_cuts', 'oversize_regions'):
            require(any(v['counts'].get(stop, 0) for v in passes[-2:]), 'unsubstantiated pruning')
        elif stop == 'cut_pairs':
            require(passes[-1]['counts']['cut_pair_reservation'] > cap[stop] - used[stop], 'cut admission')
        else:
            require(stop == 'work' and passes[-1]['end'] == stop, 'unknown stop')
    return sequence


def run_suite(build, suffix=''):
    candidate_bin = build / ('aig-candidate' + suffix)
    trial_bin = build / ('aig-trial' + suffix)
    cases = pipeline_cases()
    results = {}
    with tempfile.TemporaryDirectory(prefix='aig-pipeline-tests-') as tmp_str:
        tmp = Path(tmp_str)
        for name, (data, limits) in cases.items():
            folder = tmp / name
            folder.mkdir()
            source, b2, output = folder / 'original.aag', folder / 'b2.aag', folder / 'b5.aag'
            source.write_bytes(data)
            Run.clean(Run(folder).process('b2', [candidate_bin, source, b2], 15))
            report = Search(b2, trial_bin, folder, limits).finish(output)
            sequence = audit_search(folder, b2, output, report)
            if stats(data)['inputs'] <= 12:
                require(exhaustive(data, output.read_bytes())['status'] == 'EQUIVALENT', f'{name} final truth mismatch')
            results[name] = {
                'reason': report['reason'],
                'accepted': len(sequence),
                'sequence': sequence,
                'reachable_ands': report['after']['reachable_ands'],
                'max_output_depth': report['after']['max_output_depth'],
                'sha256': sha(output),
            }
            if name in ('balance-exposes-rewrite', 'rewrite-exposes-balance', 'zero'):
                repeat = tmp / (name + '-repeat')
                repeat.mkdir()
                proc = Run(repeat).process(
                    'repeat',
                    [sys.executable, '-B', '-m', 'optimizer.pipeline.scheduler', b2, repeat / 'out.aag',
                     trial_bin, repeat, json.dumps(asdict(limits), sort_keys=True)],
                    30, {'PYTHONPATH': str(ROOT), 'PYTHONHASHSEED': '1703'},
                )
                Run.clean(proc)
                require(json.loads(proc['stdout']) == report and sha(repeat / 'out.aag') == sha(output) and
                        (repeat / 'decisions.json').read_bytes() == (folder / 'decisions.json').read_bytes(),
                        f'{name} seeded determinism')
            if name == 'interface-512':
                probe_dir = tmp / 'probe-check'
                probe_dir.mkdir()
                proc = Run(probe_dir).process(
                    'probe',
                    [sys.executable, '-B', '-m', 'optimizer.pipeline.probe', b2, trial_bin, probe_dir],
                    30, {'PYTHONPATH': str(ROOT)},
                )
                Run.clean(proc)
                require(load_json(probe_dir / 'report.json') == report and
                        sha(probe_dir / 'diagnostic.aag') == sha(output), 'probe trajectory parity')

    require([x[:2] for x in results['balance-exposes-rewrite']['sequence']] == [[1, 'balance'], [1, 'rewrite']] and
            [x[:2] for x in results['rewrite-exposes-balance']['sequence']] == [[1, 'rewrite'], [2, 'balance']],
            'missing pass-order interaction')
    expected_boundaries = {
        'zero': ('evaluations', 0),
        'between': ('evaluations', 1),
        'during': ('evaluations', 1),
        'untried': ('work', 0),
        'balanced': ('no_progress_round', 0),
        'constants': ('no_progress_round', 0),
        'four-factors': ('accepted', 4),
        'cut-admission': ('cut_pairs', 0),
        'no-round': ('rounds', 0),
        'one-round': ('rounds', 1),
        'smaller-size': ('graph_units', 0),
        'interface-511': ('no_progress_round', 1),
        'interface-512': ('no_progress_round', 1),
        'interface-513': ('graph_units', 0),
        'shared-513': ('graph_units', 0),
        'wide-512': ('work', 0),
    }
    for name, (reason, accepted) in expected_boundaries.items():
        require((results[name]['reason'], results[name]['accepted']) == (reason, accepted),
                f'boundary outcome {name}: {(results[name]["reason"], results[name]["accepted"])}')
    require(results['reuse']['reachable_ands'] == 2 and results['shared-products']['reachable_ands'] == 3 and
            results['deep-512']['max_output_depth'] < 509, 'global B5 objectives')
    return {'group': 'pipeline', 'cases': len(results)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, default=ROOT / 'build')
    parser.add_argument('--suffix', default='', help='optional binary suffix such as -san')
    args = parser.parse_args()
    print(json.dumps(run_suite(args.build.resolve(), args.suffix), sort_keys=True))


if __name__ == '__main__':
    main()
