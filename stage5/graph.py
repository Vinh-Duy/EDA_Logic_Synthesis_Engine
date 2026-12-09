"""Views of canonical artifacts produced by the native reader and B2 constructor."""
from collections import Counter
from dataclasses import dataclass
from verification.common import require


class Graph:
    def __init__(self, data):
        rows = iter(data.splitlines())
        tag, maximum, n, zero, o, a = next(rows).split()
        self.n, self.o, self.a = int(n), int(o), int(a)
        require(tag == b'aag' and zero == b'0' and int(maximum) == self.n + self.a, 'invalid internal header')
        require(0 <= self.n <= 4096 and 1 <= self.o <= 4096 and 0 <= self.a <= 65536, 'profile bounds')
        for i in range(1, self.n + 1):
            require(int(next(rows)) == i * 2, 'invalid input order')
        self.outputs = tuple(int(next(rows)) for _ in range(self.o))
        require(all(0 <= x <= 2*int(maximum)+1 for x in self.outputs), 'invalid output literal')
        self.gates = {}
        self.depth = [0] * (self.n + 1)
        self.pins = Counter()
        self.slots = Counter(x >> 1 for x in self.outputs)
        for i in range(self.n + 1, self.n + self.a + 1):
            lhs, hi, lo = map(int, next(rows).split())
            require(lhs == 2*i and 0 <= lo <= hi < lhs, 'invalid internal gate order')
            self.gates[i] = (hi, lo)
            self.depth.append(1 + max(self.depth[hi >> 1], self.depth[lo >> 1]))
            self.pins.update((hi >> 1, lo >> 1))
        require(next(rows, None) is None, 'extra internal records')
        self.depths = [self.depth[x >> 1] for x in self.outputs]

    def check_compact(self):
        keys = set(self.gates.values())
        require(len(keys) == self.a and all(b > 1 and a//2 != b//2 for a,b in keys),
                'input is not structurally reduced')
        require(all(self.pins[node] + self.slots[node] > 0 for node in self.gates), 'dangling definition')

    @property
    def units(self):
        return self.n + self.o + self.a


@dataclass
class Proposal:
    root: int
    steps: list
    result: int
    description: dict

    def encode(self):
        records = [f'{self.root} {len(self.steps)}', *(f'{a} {b}' for a, b in self.steps), str(self.result)]
        return '\n'.join(records) + '\n'


def policy(arm, old_count, old_depths, new_count, new_depths):
    require(len(old_depths) == len(new_depths) > 0, 'positional depth count')
    if any(new > old for old, new in zip(old_depths, new_depths)):
        return 'output_depth_regression'
    if arm == 'b3':
        if new_count > old_count:
            return 'area_regression'
        return 'accept' if sum(new_depths) < sum(old_depths) else 'no_depth_gain'
    if arm == 'b4':
        return 'accept' if new_count < old_count else 'no_area_gain'
    raise ValueError('unknown arm')
