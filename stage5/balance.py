"""A region contains only positive, privately held AND fanins."""
from heapq import heapify, heappop, heappush
from .graph import Proposal

MAX_LEAVES = 64


def region(g, root):
    pending = list(g.gates[root])
    leaves = []
    while pending:
        lit = pending.pop()
        node = lit >> 1
        if lit % 2 == 0 and node in g.gates and g.pins[node] + g.slots[node] == 1:
            pending.extend(g.gates[node])
        else:
            leaves.append(lit)
        if len(pending) + len(leaves) > MAX_LEAVES:
            return None
    return sorted(leaves)


def proposals(g, counts):
    for root in reversed(g.gates):
        leaves = region(g, root)
        if leaves is None:
            counts['oversize_regions'] += 1
            continue
        if len(leaves) <= 2:
            continue
        queue = [(g.depth[lit >> 1], lit) for lit in leaves]
        heapify(queue)
        steps = []
        while len(queue) > 1:
            da, a = heappop(queue)
            db, b = heappop(queue)
            reg = 2*(root + len(steps))
            steps.append((a, b))
            heappush(queue, (1 + max(da, db), reg))
        yield Proposal(root, steps, queue[0][1], dict(leaves=leaves))
