"""Independent qualification of a trajectory from the original trial files."""
from collections import Counter
import json
from equivalence.qualification.oracles import exhaustive
from stage4.tests.graphs import stats
from stage5 import balance, rewrite
from stage5.graph import Graph
from stage5.qualify import signature
from verification.common import load_json, require, sha


def metrics_match(data, measured):
    ref = stats(data)
    require(all(measured[k] == v for k, v in ref.items()) and
            measured['sum_output_depth'] == sum(ref['output_depths']), 'independent structural metrics')


def audit_search(folder, initial, output, report):
    trace = load_json(folder/'decisions.json')
    require(sha(folder/'decisions.json') == report['decisions_sha256'], 'trace identity')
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
            require(any(v['counts'].get('accepted', 0) for v in passes[pos-2:pos]), 'continued no-progress round')
        kind = ('balance', 'rewrite')[pos % 2]
        rnd = 1 + pos // 2
        require((visit['mechanism'], visit['round'], visit['start']) == (kind, rnd, sha(current)), 'pass order or generation')
        data = current.read_bytes()
        old = stats(data)
        g = Graph(data)
        proposals = (balance.proposals if kind == 'balance' else rewrite.proposals)(g, Counter())
        counts = Counter(visit['counts'])
        require(counts['evaluations'] == counts['accepted'] + counts['rejected'] and counts['accepted'] <= 1
                and counts['constructed'] == counts['evaluations'] + counts['untried_plans'], 'pass trial counts')
        if kind == 'rewrite' and visit['end'] != 'cut_pairs':
            cut_sets = rewrite.cut_sets(g, Counter())
            require(counts['cut_pairs'] == sum(len(cut_sets[a//2])*len(cut_sets[b//2]) for a,b in g.gates.values()),
                    'actual pair ledger')
        accepted_work = rejected_work = accepted = materialized = 0
        for evaluation in range(counts['evaluations']):
            row = trace[index]
            tag = f'trial-{index:03d}'
            plan = next(proposals)
            require(row['trial'] == tag and row['before'] == sha(current) and row['root'] == plan.root
                    and (folder/(tag+'.plan')).read_text() == plan.encode()
                    and (row['round'], row['mechanism']) == (rnd, kind), 'candidate enumeration or generation')
            charge = 6*(1 + g.units + len(plan.steps))
            require(charge == row['charge'], 'trial debit')
            proc = load_json(folder/(tag+'.process.json'))
            require(proc['exit'] == 0 and proc['state'] == 'EXITED' and json.loads(proc['stdout']) == row['cost'],
                    'missing native evaluation')
            trial = folder/(tag+'.aag')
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
                        (len(right-left), len(left-right), len(right & shared)), 'structural set differences')
                require(after['defined_ands'] == after['reachable_ands'] == cost['reachable_ands']
                        and after['output_depths'] == cost['output_depths'] and sha(trial) == row['after'], 'trial cost')
                before_n, after_n = old['reachable_ands'], after['reachable_ands']
                ds, dt = old['output_depths'], after['output_depths']
                require(len(ds) == len(dt) and old['inputs'] == after['inputs'], 'trial interface')
                good = after_n <= before_n and all(t <= s for s,t in zip(ds,dt))
                good &= (dt != ds) if kind == 'balance' else (after_n < before_n)
                require(good == (row['decision'] == 'accept'), 'positional objective')
                if old['inputs'] <= 12:
                    require(exhaustive(data, trial_bytes)['status'] == 'EQUIVALENT', 'trial truth')
                if good:
                    require((after_n, sum(dt)) < (before_n, sum(ds)) and evaluation == counts['evaluations']-1,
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
            charge = 6*(1+g.units+len(next_plan.steps))
            require(counts['untried_charge'] == charge and total['work'] + accepted_work + rejected_work + charge
                    > limits['work'], 'premature reconstruction stop')
        require((counts['accepted'], counts['work'], counts['accepted_work'], counts['rejected_work'],
                 counts['kernel_analyses'], counts['candidate_metric_reads']) ==
                (accepted, accepted_work+rejected_work, accepted_work, rejected_work, 3*materialized, materialized)
                and visit['incumbent'] == sha(current), 'per-pass ledger')
        total.update(counts)
    require(len(list(folder.glob('trial-*.process.json'))) == index, 'unreported native search work')
    require(total == Counter(report['totals']) and len(trace) == index == total['evaluations']
            and current.read_bytes() == output.read_bytes() and sha(output) == report['result_sha256']
            and report['improvement'] == bool(sequence), 'trajectory or final incumbent')
    metrics_match(output.read_bytes(), report['after'])
    cap = dict(evaluations=limits['evaluations'], work=limits['work'], rounds=limits['rounds'],
               accepted=4, cut_pairs=limits['cut_pairs'])
    used = {k: ((len(passes)+1)//2 if k == 'rounds' else total[k]) for k in cap}
    require(cap == report['configured'] and used == report['used'] and
            report['remaining'] == {k: cap[k]-used[k] for k in cap} and
            all(used[k] <= cap[k] for k in cap), 'shared budget')
    require(report['overhead'] == dict(rounds=used['rounds'], passes=len(passes), b2_metric_reads=1,
                                      final_incumbent_reads=1, trajectories=1), 'scheduler overhead')
    stop = report['reason']
    if stop == 'graph_units':
        require(Graph(initial.read_bytes()).units > limits['graph_units'] and not passes and
                report['termination'] == 'UNSUPPORTED_ADVANCED_SIZE', 'size classification')
    elif stop == 'no_progress_round':
        require(report['termination']=='CONVERGED' and len(passes)>=2 and len(passes)%2==0
                and [v['end'] for v in passes[-2:]]==['scanned','scanned'], 'false convergence')
    else:
        require(report['termination'] == 'BUDGET_LIMITED', 'limited classification')
        if stop in ('rounds','accepted','evaluations'):
            require(used[stop] == cap[stop], 'premature stop')
        elif stop in ('pruned_cuts','oversize_regions'):
            require(any(v['counts'].get(stop,0) for v in passes[-2:]), 'unsubstantiated pruning')
        elif stop == 'cut_pairs':
            require(passes[-1]['counts']['cut_pair_reservation'] > cap[stop] - used[stop], 'cut admission')
        else:
            require(stop == 'work' and passes[-1]['end'] == stop, 'unknown stop')
    return sequence
