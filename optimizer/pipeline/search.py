"""One bounded B3 or B4 pass from a compact B2 file. All outputs here are diagnostic."""
from collections import Counter
import argparse
import json
from pathlib import Path
import shutil
from equivalence.process import Run
from equivalence.verify import read_operand
from equivalence.common import json_file, require, sha
from optimizer import balancing
from optimizer.graph import Graph, policy
from optimizer.rewriting import rewriter

LIMITS = dict(graph_units=512, evaluations=64, work=100000, accepted=4, sweeps=4)


def search(arm, source, output, kernel, work, limit):
    require(arm in ('b3','b4'), 'unavailable optimization arm')
    generate = balancing.proposals if arm == 'b3' else rewriter.proposals
    require(0 <= limit <= LIMITS['evaluations'], 'evaluation limit outside qualified range')
    run = Run(work)
    current = source
    rows = []
    counts = Counter()
    accepted = charged = sweeps = 0
    stop = None
    while True:
        graph = Graph(read_operand(current))
        graph.check_compact()
        if graph.units > LIMITS['graph_units']:
            stop = 'graph_units'
            break
        sweeps += 1
        for plan in generate(graph, counts):
            charge = 6 * (1 + graph.units + len(plan.steps))
            if len(rows) >= limit or charged + charge > LIMITS['work']:
                stop = 'evaluations' if len(rows) >= limit else 'work'
                break
            charged += charge
            tag = f'trial-{len(rows):03}'
            script, candidate = work/(tag+'.plan'), work/(tag+'.aag')
            script.write_text(plan.encode(), encoding='ascii')
            proc = run.process(tag, [kernel, current, script, candidate], 5)
            run.clean(proc)
            cost = json.loads(proc['stdout'])
            row = dict(root=plan.root, proposal=plan.description, before=sha(current),
                       trial=tag, sweep=sweeps, cost=cost)
            rows.append(row)
            if cost.get('invalid_dependency'):
                row['decision'] = 'invalid_dependency'
                continue
            diff = graph.a - cost['reachable_ands']
            require(diff == cost['newly_unreachable'] - cost['newly_reachable'], 'whole-graph gain discrepancy')
            row.update(gain=diff, after=sha(candidate), decision=policy(
                arm, graph.a, graph.depths, cost['reachable_ands'], cost['output_depths']))
            if row['decision'] == 'accept':
                current = candidate
                accepted += 1
                break
        else:
            break
        if stop:
            break
        if accepted >= LIMITS['accepted'] or sweeps >= LIMITS['sweeps']:
            stop = 'accepted_or_sweeps'
            break
    if not stop and counts['oversize_regions']:
        stop = 'region_leaves'
    if not stop and counts['pruned_cuts']:
        stop = 'cuts_per_node'
    with output.open('xb') as dest, current.open('rb') as src:
        shutil.copyfileobj(src, dest)
    json_file(work/'decisions.json', rows)
    final = Graph(read_operand(output))
    final.check_compact()
    metrics = dict(defined_ands=final.a, reachable_ands=final.a, unreachable_ands=0, output_depths=final.depths,
                   max_output_depth=max(final.depths), sum_output_depth=sum(final.depths))
    return dict(metrics=metrics, emitted=arm, status='UNVERIFIED', optimization_status='BUDGET_LIMITED' if stop else
                ('IMPROVED' if accepted else 'NO_IMPROVEMENT'), stop=stop, b2_sha256=sha(source),
                result_sha256=sha(output), evaluations=len(rows), accepted=accepted, rejected=len(rows)-accepted,
                counters=dict(counts), work=charged, sweeps=sweeps, limits={**LIMITS, 'evaluations': limit})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('arm')
    for name in ('source', 'output', 'kernel', 'work'):
        p.add_argument(name, type=Path)
    p.add_argument('limit', type=int)
    print(json.dumps(search(**vars(p.parse_args()))))


if __name__ == '__main__':
    main()
