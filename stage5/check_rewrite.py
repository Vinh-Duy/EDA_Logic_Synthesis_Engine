"""Independent specifications for cuts, truth rows, programs and polarity."""
from collections import Counter
from itertools import permutations, product
from time import monotonic
from equivalence.qualification.fixtures import aag
from verification.common import require, json_file
from . import rewrite
from .graph import Graph
from .library import library


def disjunctive_graph(table, order):
    """Build literal minterms directly from the externally specified rows."""
    gates = []
    def join(a,b):
        gates.append(tuple(sorted((a,b),reverse=True)))
        return 2*(3+len(gates))
    terms = []
    for assignment in range(8):
        if table & (1<<assignment):
            abc = [(2+2*i) ^ (1-((assignment>>pos)&1)) for pos,i in enumerate(order)]
            terms.append(join(join(abc[0],abc[1]),abc[2]))
    if not terms:
        tmp = join(join(2,4),6)
        result = join(tmp,tmp^1)
    else:
        result = terms[0]
        for term in terms[1:]:
            result = join(result^1,term^1)^1
    return Graph(aag(3,gates,[result])),result


def scalar_cut(g, root, leaves, row):
    # Evaluate a topological prefix in three-valued structural logic. An
    # unknown operand denotes an uncovered PI path even if its sibling is zero.
    values = {0:False}
    values.update({leaf:bool((row>>i)&1) for i,leaf in enumerate(leaves)})
    for gate,(a,b) in g.gates.items():
        if gate > root:
            break
        if gate not in values and a//2 in values and b//2 in values:
            values[gate] = (values[a//2] != bool(a%2)) and (values[b//2] != bool(b%2))
    require(root in values, 'independent uncovered path')
    return int(values[root])


def library_checks(out):
    tick = monotonic()
    rows = {}
    inventory = {}
    for width in range(4):
        entries=library(width)
        count=1<<(1<<width)
        require(set(entries)==set(range(count)), 'missing library functions')
        inventory[width] = {}
        checks=0
        for table,programs in entries.items():
            require(1 <= len(programs) <= 4 and len(set(programs))==len(programs),'candidate diversity cap')
            inventory[width][table] = [[p.steps,p.result] for p in programs]
            for prog in programs:
                require(len(prog.steps)<=64, 'instruction budget')
                for row in range(1<<width):
                    values = [0]+[(row>>j)&1 for j in range(width)]
                    for a,b in prog.steps:
                        values.append((values[a//2]^(a%2)) & (values[b//2]^(b%2)))
                    observed=values[prog.result//2]^(prog.result%2)
                    require(observed == ((table>>row)&1), 'independent library row disagreement')
                    checks+=1
        rows[width]=dict(functions=count,programs=sum(map(len,entries.values())),rows=checks,
            max_steps=max(len(p.steps) for ps in entries.values() for p in ps))
    json_file(out/'library.json',inventory)
    elapsed = monotonic()-tick
    permutations_checked=0
    for table in range(256):
        for order in permutations(range(3)):
            g, output = disjunctive_graph(table,order)
            leaves=(1,2,3)
            packed=rewrite.truth(g,output//2,leaves) ^ (255 if output%2 else 0)
            for row in range(8):
                expected_row=sum(((row>>i)&1)<<k for k,i in enumerate(order))
                expected=(table>>expected_row)&1
                require((packed>>row)&1 == expected == (scalar_cut(g,output//2,leaves,row)^(output%2)),
                        'independent minterm, scalar or permuted truth disagreement')
            permutations_checked+=1
    constant=Graph(aag(0,[(1,0)],[2]))
    cuts=rewrite.cut_sets(constant,Counter())
    require(cuts[1]==[(1,),()] and rewrite.truth(constant,1,())==0, 'constant frontier')
    report=dict(widths=rows,permuted_functions=permutations_checked,permuted_rows=8*permutations_checked,
                generation_and_scalar_audit_s=round(elapsed,6),retained_json_bytes=(out/'library.json').stat().st_size)
    json_file(out/'library-summary.json',report)
    return report


def check_cuts(data):
    g = Graph(data)
    counts=Counter()
    cuts=rewrite.cut_sets(g,counts)
    for root in g.gates:
        retained=cuts[root]
        require(retained[0]==(root,) and len(set(retained))==len(retained)<=8, 'cut cap or trivial cut')
        for leaves in retained[1:]:
            require(root not in leaves and tuple(sorted(set(leaves)))==leaves and len(leaves)<=3, 'cut identity')
            packed=rewrite.truth(g,root,leaves)
            for row in range(1<<len(leaves)):
                require((packed>>row)&1==scalar_cut(g,root,leaves,row),'cut separator or table')
    return counts
