"""Generate bounded Shannon DAGs locally. All expression ordering is structural."""
from dataclasses import dataclass
from functools import lru_cache
from itertools import permutations
from verification.common import require

PER_FUNCTION = 4
ZERO = (0, (0, 0))


def neg(term):
    phase, body = term
    return (1-phase, body)


def join(a, b):
    if a == ZERO or b == ZERO or a == neg(b):
        return ZERO
    if a == neg(ZERO) or a == b:
        return b
    if b == neg(ZERO):
        return a
    low, high = sorted((a,b))
    return (0, (1, low, high))


def mux(x, low, high):
    if low == high:
        return low
    if low == neg(ZERO):
        return neg(join(x, neg(high)))
    if high == neg(ZERO):
        return neg(join(neg(x), neg(low)))
    return neg(join(neg(join(neg(x),low)), neg(join(x,high))))


@dataclass(frozen=True, order=True)
class Program:
    steps: tuple
    result: int


def encode(expr, width):
    steps = []
    emitted = {}
    def emit(term):
        phase, body = term
        if body[0] == 0:
            return 2*body[1] + phase
        if body not in emitted:
            pair = tuple(sorted((emit(body[1]), emit(body[2])), reverse=True))
            steps.append(pair)
            emitted[body] = 2*(width + len(steps))
        return emitted[body] ^ phase
    root = emit(expr)
    return Program(tuple(steps),root)


def decompose(table, order, assignment=0):
    if not order:
        return (table >> assignment & 1, ZERO[1])
    var, *rest = order
    return mux((0,(0,var+1)), decompose(table,rest,assignment),
               decompose(table,rest,assignment | (1<<var)))


def scalar(program, inputs):
    # Explicit positive and negative entries, one Boolean row at a time.
    values = [False,True]
    for bit in inputs:
        values.extend((bool(bit),not bit))
    for a,b in program.steps:
        bit = values[a] and values[b]
        values.extend((bit,not bit))
    return values[program.result]


@lru_cache(maxsize=4)
def library(width):
    require(0 <= width <= 3, 'library width')
    entries = {}
    rows = 1 << width
    mask = (1<<rows)-1
    for table in range(mask+1):
        forms = set()
        for order in permutations(range(width)):
            forms.add(encode(decompose(table, order),width))
            forms.add(encode(neg(decompose(mask ^ table, order)),width))
        chosen = sorted(forms, key=lambda p:(len(p.steps),p))[:PER_FUNCTION]
        for program in chosen:
            for row in range(rows):
                inputs = [(row >> i) & 1 for i in range(width)]
                require(scalar(program,inputs) == bool(table & (1<<row)), 'invalid generated candidate function')
        entries[table] = tuple(chosen)
    return entries
