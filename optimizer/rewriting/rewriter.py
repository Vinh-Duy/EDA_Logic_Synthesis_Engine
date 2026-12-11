"""Bounded three-leaf cut rewriting on a single immutable graph generation."""
from equivalence.common import require
from optimizer.graph import Proposal
from .library import library

CUTS_PER_NODE = 8


def cone(graph, root, leaves):
    require(len(leaves)<=3 and tuple(sorted(set(leaves)))==leaves and
            all(0 < node < root for node in leaves), 'invalid cut identity or self reference')
    inside, touched = set(), set()
    pending = [root]
    while pending:
        node = pending.pop()
        if node in leaves:
            touched.add(node)
        elif node and node not in inside:
            require(node in graph.gates, 'incomplete cut reaches an unbound input')
            inside.add(node)
            pending.extend(lit >> 1 for lit in graph.gates[node])
    return sorted(inside), tuple(sorted(touched))


def cut_sets(graph, counts):
    cuts = {0:[()]}
    cuts.update({i:[(i,)] for i in range(1,graph.n+1)})
    for root,(a,b) in graph.gates.items():
        merged = set()
        for left in cuts[a >> 1]:
            for right in cuts[b >> 1]:
                union = tuple(sorted(set(left).union(right)))
                if len(union) <= 3:
                    merged.add(union)
        kept = []
        for leaves in sorted(merged, key=lambda cut:(len(cut),cut)):
            if any(set(other).issubset(leaves) for other in kept):
                counts['subsumed_cuts'] += 1
                continue
            if len(kept) == CUTS_PER_NODE-1:
                counts['pruned_cuts'] += 1
                continue
            _, touched = cone(graph, root, leaves)
            if touched != leaves:
                counts['shadowed_cuts'] += 1
                continue
            kept.append(leaves)
        cuts[root] = [(root,),*kept]
    return cuts


def truth(graph, root, leaves):
    inside,touched = cone(graph,root,leaves)
    require(touched == leaves, 'cut leaf outside frontier')
    rows = 1 << len(leaves)
    mask = (1<<rows)-1
    values = {0:0}
    for i,leaf in enumerate(leaves):
        values[leaf] = sum(1<<r for r in range(rows) if r & (1<<i))
    def column(lit):
        return values[lit >> 1] ^ (mask if lit & 1 else 0)
    for node in inside:
        a,b = graph.gates[node]
        values[node] = column(a) & column(b)
    return values[root]


def instantiate(root, leaves, table, program):
    base = [0,*[2*node for node in leaves]]
    def literal(lit):
        return base[lit >> 1] ^ (lit & 1)
    steps = []
    for a,b in program.steps:
        steps.append((literal(a),literal(b)))
        base.append(2*(root+len(steps)-1))
    result = literal(program.result)
    # Validate the *instantiated* stream against independent leaf assignments.
    for row in range(1<<len(leaves)):
        values = {0:False,1:True}
        for i,node in enumerate(leaves):
            bit = bool(row & (1<<i))
            values[2*node],values[2*node+1] = bit,not bit
        for reg,(a,b) in enumerate(steps,root):
            bit = values[a] and values[b]
            values[2*reg],values[2*reg+1] = bit,not bit
        require(values[result] == bool((table>>row)&1), 'instantiated program truth mismatch')
    return Proposal(root,steps,result,dict(leaves=leaves,table=table,program=[program.steps,program.result]))


def proposals(graph, counts):
    cuts = cut_sets(graph, counts)
    for root in reversed(graph.gates):
        for leaves in cuts[root][1:]:
            table = truth(graph,root,leaves)
            programs = library(len(leaves)).get(table,())
            if not programs:
                counts['missing_candidates'] += 1
            for program in programs:
                yield instantiate(root,leaves,table,program)
