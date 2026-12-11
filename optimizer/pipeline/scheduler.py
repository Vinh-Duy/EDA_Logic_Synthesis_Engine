"""One alternating trajectory from an immutable, compact B2 snapshot."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import json
from pathlib import Path

from equivalence.common import json_file, require, sha
from equivalence.process import Run
from equivalence.verify import digest, read_operand
from optimizer import balancing
from optimizer.graph import Graph, policy
from optimizer.rewriting import rewriter
from optimizer.rewriting.library import library

VERSION = 'alternating-v1'
ORDER = ('balance', 'rewrite')


@dataclass(frozen=True)
class Limits:
    evaluations: int = 64
    work: int = 100000
    rounds: int = 4
    graph_units: int = 512
    cut_pairs: int = 131072

    def validate(self):
        for key, upper in asdict(Limits()).items():
            value = getattr(self, key)
            require(type(value) is int and 0 <= value <= upper, 'invalid budget: ' + key)


class Exhausted(Exception):
    """A deterministic admission failure, before starting the bounded operation."""


def metrics(g):
    return dict(inputs=g.n, outputs=g.o, defined_ands=g.a, reachable_ands=g.a,
                max_output_depth=max(g.depths), output_depths=g.depths, sum_output_depth=sum(g.depths))


def compact(data):
    g = Graph(data)
    g.check_compact()
    return g


def proposals(kind, g, counts, remaining_pairs, libraries):
    if kind == 'balance':
        last = g.n + g.a + 1
        for plan in balancing.proposals(g, counts):
            counts['roots_examined'] += last - plan.root
            last = plan.root
            yield plan
        counts['roots_examined'] += last - g.n - 1
        return

    # Admit the entire qualified cut-table operation before entering it.
    # Each of the two fanins has at most CUTS_PER_NODE cuts.
    reserve = g.a * rewriter.CUTS_PER_NODE ** 2
    counts['cut_pair_reservation'] = reserve
    if reserve > remaining_pairs:
        raise Exhausted('cut_pairs')
    cuts = rewriter.cut_sets(g, counts)
    counts['cut_tables'] += 1
    counts['cut_pairs'] += sum(len(cuts[a >> 1]) * len(cuts[b >> 1]) for a, b in g.gates.values())
    counts['retained_cuts'] += sum(len(cuts[node]) for node in g.gates)
    for root in reversed(g.gates):
        counts['roots_examined'] += 1
        for leaves in cuts[root][1:]:
            table = rewriter.truth(g, root, leaves)
            counts['cut_functions'] += 1
            width = len(leaves)
            if width not in libraries:
                # The qualified generator is pure. Keep its four tables request-local.
                libraries[width] = library.__wrapped__(width)
                counts[f'library_build_width_{width}'] += 1
            for program in libraries[width][table]:
                yield rewriter.instantiate(root, leaves, table, program)


class Search:
    def __init__(self, source, kernel, work, limits):
        limits.validate()
        self.limits = limits
        self.kernel = kernel
        self.run = Run(work)
        self.path = source
        data = read_operand(source)
        self.graph = compact(data)
        self.identity = digest(data)
        self.initial = self.identity
        self.before = metrics(self.graph)
        self.libraries = {}
        self.totals = Counter()
        self.passes = []
        self.trials = []
        self.rounds = 0

    def journal(self, event, **fields):
        # Each append closes before the next potentially interrupted operation.
        with (self.run.work/'search.jsonl').open('a', encoding='ascii') as stream:
            stream.write(json.dumps(dict(event=event, round=self.rounds, **fields), sort_keys=True) + '\n')

    def available(self, name, local):
        cap = getattr(self.limits, name)
        return cap - self.totals[name] - local[name]

    def evaluate(self, kind, plan, local):
        charge = 6 * (1 + self.graph.units + len(plan.steps))
        local['constructed'] += 1
        local['plan_steps'] += len(plan.steps)
        if charge > self.available('work', local):
            local['untried_plans'] += 1
            local['untried_charge'] += charge
            raise Exhausted('work')
        local['work'] += charge
        local['evaluations'] += 1
        tag = f'trial-{len(self.trials):03d}'
        planfile = self.run.work / (tag + '.plan')
        trial = self.run.work / (tag + '.aag')
        planfile.write_text(plan.encode(), encoding='ascii')
        self.journal('trial_started', trial=tag, incumbent=self.identity, charge=charge)
        proc = self.run.process(tag, [self.kernel, self.path, planfile, trial], 5)
        self.run.clean(proc)
        cost = json.loads(proc['stdout'])
        row = dict(trial=tag, round=self.rounds, mechanism=kind, before=self.identity,
                   root=plan.root, proposal=plan.description, charge=charge, cost=cost)
        self.trials.append(row)
        if cost.get('invalid_dependency'):
            require(not trial.exists(), 'invalid dependency emitted a graph')
            row['decision'] = 'invalid_dependency'
        else:
            # Independently decode the exact serialization used by the next generation.
            data = read_operand(trial)
            candidate = compact(data)
            local['candidate_metric_reads'] += 1
            local['kernel_analyses'] += 3
            g = self.graph
            require((g.n, g.o) == (candidate.n, candidate.o) and
                    candidate.a == cost['reachable_ands'] and candidate.depths == cost['output_depths']
                    and g.a - candidate.a == cost['newly_unreachable'] - cost['newly_reachable'],
                    'whole-graph trial metrics disagree')
            decision = policy('b3' if kind == 'balance' else 'b4', g.a, g.depths, candidate.a, candidate.depths)
            row.update(after=digest(data), decision=decision)
            if decision == 'accept':
                self.graph, self.path, self.identity = candidate, trial, row['after']
                local['accepted'] += 1
                local['accepted_work'] += charge
                return True
        local['rejected'] += 1
        local['rejected_work'] += charge
        return False

    def visit(self, kind):
        local = Counter()
        visit = dict(mechanism=kind, round=self.rounds, start=self.identity)
        self.passes.append(visit)
        self.journal('pass_started', mechanism=kind, incumbent=self.identity)
        plans = proposals(kind, self.graph, local, self.available('cut_pairs', local), self.libraries)
        try:
            while True:
                if self.available('evaluations', local) == 0:
                    raise Exhausted('evaluations')
                plan = next(plans, None)
                if plan is None:
                    visit['end'] = 'scanned'
                    break
                if self.evaluate(kind, plan, local):
                    visit['end'] = 'accepted'
                    break
        except Exhausted as exc:
            visit['end'] = str(exc)
            raise
        finally:
            plans.close()
            visit.update(counts=dict(local), incumbent=self.identity)
            self.totals.update(local)
            self.journal('pass_stopped', mechanism=kind, incumbent=self.identity, counts=dict(local),
                         end=visit.get('end', 'failure'))
        return local

    def optimize(self):
        if self.graph.units > self.limits.graph_units:
            return 'UNSUPPORTED_ADVANCED_SIZE', 'graph_units'
        try:
            while self.rounds < self.limits.rounds:
                if self.totals['evaluations'] == self.limits.evaluations:
                    raise Exhausted('evaluations')
                self.rounds += 1
                round_counts = Counter()
                for kind in ORDER:
                    if self.totals['evaluations'] == self.limits.evaluations:
                        raise Exhausted('evaluations')
                    round_counts.update(self.visit(kind))
                    if self.totals['accepted'] >= 4:
                        raise Exhausted('accepted')
                if not round_counts['accepted']:
                    for name in ('oversize_regions', 'pruned_cuts'):
                        if round_counts[name]:
                            raise Exhausted(name)
                    return 'CONVERGED', 'no_progress_round'
            raise Exhausted('rounds')
        except Exhausted as exc:
            return 'BUDGET_LIMITED', str(exc)

    def finish(self, output):
        classification, reason = self.optimize()
        data = read_operand(self.path)
        require(digest(data) == self.identity, 'incumbent identity changed')
        with output.open('xb') as stream:
            stream.write(data)
        json_file(self.run.work/'decisions.json', self.trials)
        capacities = dict(evaluations=self.limits.evaluations, work=self.limits.work,
                          cut_pairs=self.limits.cut_pairs, rounds=self.limits.rounds, accepted=4)
        used = {k: self.rounds if k == 'rounds' else self.totals[k] for k in capacities}
        remaining = {k: v - used[k] for k, v in capacities.items()}
        require(min(remaining.values()) >= 0, 'shared budget overrun')
        return dict(status='UNVERIFIED', emitted='b5', strategy=VERSION, limits=asdict(self.limits),
                    b2_sha256=self.initial, result_sha256=self.identity, before=self.before, after=metrics(self.graph),
                    termination=classification, reason=reason, improvement=bool(self.totals['accepted']),
                    passes=self.passes, totals=dict(self.totals), configured=capacities, used=used, remaining=remaining,
                    decisions_sha256=sha(self.run.work/'decisions.json'),
                    overhead=dict(rounds=self.rounds, passes=len(self.passes), b2_metric_reads=1,
                                  final_incumbent_reads=1, trajectories=1))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output', 'kernel', 'work'):
        p.add_argument(name, type=Path)
    p.add_argument('config', type=json.loads)
    a = p.parse_args()
    result = Search(a.source, a.kernel, a.work, Limits(**a.config)).finish(a.output)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
