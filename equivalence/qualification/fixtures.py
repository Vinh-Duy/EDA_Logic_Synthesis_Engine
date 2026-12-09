"""Deterministic, unscored verification obligations. All transforms are test fixtures."""
from dataclasses import dataclass
from pathlib import Path
import random

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / 'tests/fixtures'
OLD = ROOT / 'docs/stage0/feasibility'
SHARING = ROOT / 'tests/stage2/sharing.aag'
E = 'EQUIVALENT'
N = 'NON_EQUIVALENT'


@dataclass(frozen=True)
class Pair:
    gold: bytes
    candidate: bytes
    expected: str
    only: tuple = ()
    assignment: str | None = None


def aag(inputs, gates, outputs):
    lines = [f'aag {inputs + len(gates)} {inputs} 0 {len(outputs)} {len(gates)}']
    lines.extend(str(2 * k + 2) for k in range(inputs))
    lines.extend(map(str, outputs))
    lines.extend(f'{2 * (inputs + k + 1)} {a} {b}' for k, (a, b) in enumerate(gates))
    return ('\n'.join(lines) + '\n').encode('ascii')


def change_output(data, slot, literal=None):
    lines = data.decode('ascii').splitlines()
    pos = 1 + int(lines[0].split()[2]) + slot
    lines[pos] = str(int(lines[pos]) ^ 1 if literal is None else literal)
    return ('\n'.join(lines) + '\n').encode('ascii')


def random_pairs(seed):
    rng = random.Random(seed)
    i = 5
    gates = [(2, 5), (5, 2), (12, 7), (12, 9), (17, 19)]
    for k in range(16):
        gates.append(tuple(rng.randrange(2 * (i + len(gates))) for _ in range(2)))
    outputs = [12, 15, 20, 1, 0] + [rng.randrange(2 * (i + len(gates))) for _ in range(4)]
    raw = aag(i, gates, outputs)
    changed = aag(i, [(b, a) for a, b in gates] + [(1, 1)], outputs)
    slot = rng.randrange(len(outputs))
    return {f'random-{seed}-reordered': Pair(raw, changed, E),
            f'random-{seed}-phase': Pair(raw, change_output(changed, slot), N, (slot,))}


def cases(emissions):
    cases = {}
    for label, source in [('baseline', FIX/'baseline.aag'), ('wide', FIX/'wide.aag'),
                          ('constants', FIX/'constants.aag'), ('sharing', SHARING), ('original', OLD/'original.aag')]:
        cases['b1-' + label] = Pair(source.read_bytes(), (emissions/(label+'.aag')).read_bytes(), E)
    original = (OLD/'original.aag').read_bytes()
    cases['factored'] = Pair(original, (OLD/'equivalent.aag').read_bytes(), E)
    cases['stage0-fault'] = Pair(original, (OLD/'fault.aag').read_bytes(), N, (2,), '111')
    for label in ('lose-output-phase', 'strip-key-phase', 'wrong-reuse'):
        cases[label] = Pair(SHARING.read_bytes(), (emissions/(label+'.aag')).read_bytes(), N,
                            (7,) if label == 'wrong-reuse' else ())
    wide = (FIX/'wide.aag').read_bytes()
    for slot in range(12):
        cases[f'wide-phase-{slot}'] = Pair(wide, change_output(wide, slot), N, (slot,))
    # The high input swap crosses the lexical/numeric ordering boundary.
    cases['swap-high-inputs'] = Pair(wide, change_output(change_output(wide, 0, 5), 1, 24), N, (0, 1))
    cases['swap-outputs'] = Pair(wide, change_output(change_output(wide, 0, 4), 1, 25), N, (0, 1))
    gates = [(2, 5), (4, 6), (8, 10)]
    cases['renumber'] = Pair(aag(3, gates, [9, 10, 12]), aag(3, [(4, 6), (2, 5), (10, 8)], [11, 8, 12]), E)
    cases['shared-edge'] = Pair(aag(3, gates, [8, 8, 9, 12]), aag(3, [(2, 4), *gates[1:]], [8, 8, 9, 12]), N)
    cases['constant-change'] = Pair(aag(0, [], [0]), aag(0, [], [1]), N, (0,), '')
    cases['single-identical'] = Pair(aag(0, [], [1]), aag(0, [], [1]), E)
    # All 24 inputs must be one. An accidental extra constraint p0=0 makes this mutant survive.
    gates = [(2, 4)]
    for k in range(2, 24):
        gates.append((2 * (24 + len(gates)), 2 * (k + 1)))
    cases['rare24'] = Pair(aag(24, [], [0, 1]), aag(24, gates, [94, 1]), N, (0,), '1'*24)
    chain = [(2, 1)] + [(2*(k+1), 1) for k in range(1, 1536)]
    cases['deep1536'] = Pair(aag(1, chain, [3074]), aag(1, [], [2]), E)
    cases['unused255'] = Pair(aag(256, [(512, 1)], [514, 0]), aag(256, [], [512, 0]), E)
    for seed in (31, 97, 193, 337):
        cases.update(random_pairs(seed))
    return cases
