"""A bounded unsatisfiable pigeonhole control for the solver's own one-second limit."""
from .fixtures import aag
from equivalence import verify as engine


def pigeonhole(holes=14):
    n = (holes+1)*holes
    gates = []
    def conjunction(left, right):
        gates.append((left, right))
        return 2*(n+len(gates))
    def variable(pigeon, hole):
        return 2*(1+pigeon*holes+hole)
    clauses = []
    for bird in range(holes+1):
        none = 1
        for h in range(holes):
            none = conjunction(none, variable(bird, h)^1)
        clauses.append(none^1)
    for h in range(holes):
        for a in range(holes+1):
            for b in range(a):
                clauses.append(conjunction(variable(a, h), variable(b, h))^1)
    holds = 1
    for clause in clauses:
        holds = conjunction(holds, clause)
    return aag(n, gates, [holds]), aag(n, [], [0])


def probe(out, native):
    a, b = pigeonhole()
    left, right = out/'pigeonhole.aag', out/'false.aag'
    left.write_bytes(a)
    right.write_bytes(b)
    return engine.verify(left, right, timeout=1, evidence=out, native=native)
