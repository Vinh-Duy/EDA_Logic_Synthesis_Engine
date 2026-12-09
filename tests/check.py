"""Stage 1 CLI tests with independent fixtures and bounded deterministic generation."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import itertools
import json
from pathlib import Path
import random
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / 'tests' / 'fixtures'
OLD = ROOT / 'docs' / 'stage0' / 'feasibility'
BASE_ROWS = ('0001000', '0001000', '0011000', '0011000',
             '0101000', '0101000', '0111000', '0111000',
             '1011101', '1011101', '1011101', '1011101',
             '0101000', '0101000', '0111000', '0111000')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def assignments(width):
    return [''.join(bits) for bits in itertools.product('01', repeat=width)]


def aag(inputs, outputs, gates):
    records = [f'aag {inputs + len(gates)} {inputs} 0 {len(outputs)} {len(gates)}']
    records += [str(2 * (i + 1)) for i in range(inputs)] + list(map(str, outputs))
    records += [f'{2 * (inputs + j + 1)} {left} {right}' for j, (left, right) in enumerate(gates)]
    return ('\n'.join(records) + '\n').encode('ascii')


class Runner:
    def __init__(self, binary, path):
        self.binary = binary
        self.path = path
        self.results = []

    def file(self, name, data):
        path = self.path / name
        path.write_bytes(data)
        return path

    def cli(self, *args, code=0, stdout='', diagnostic=''):
        command = [str(self.binary), *(str(arg) for arg in args)]
        proc = subprocess.run(command, timeout=10, capture_output=True, text=True)
        error_matches = diagnostic in proc.stderr if diagnostic else not proc.stderr
        require(proc.returncode == code and proc.stdout == stdout and error_matches,
                f'{command}: expected exit {code}, stdout={stdout!r}, stderr marker {diagnostic!r}; '
                f'got exit {proc.returncode}, stdout={proc.stdout!r}, stderr={proc.stderr!r}')

    def passed(self, name, **details):
        self.results.append(dict(name=name, **details))


PARSER_CASES = {
    'missing-header': (b'', 3, 'line 1 [header]'),
    'wrong-id': (b'aax 0 0 0 1 0\n1\n', 3, '[identifier]'),
    'short-header': (b'aag 0 0 0 1\n', 3, 'missing token'),
    'extra-header': (b'aag 0 0 0 1 0 0 0 0 0 0\n1\n', 3, 'extra token'),
    'negative': (b'aag -1 0 0 1 0\n1\n', 3, '[M]'),
    'plus': (b'aag +0 0 0 1 0\n1\n', 3, '[M]'),
    'invalid-number': (b'aag 0 0 0 1x 0\n1\n', 3, '[O]'),
    'leading-zero': (b'aag 00 0 0 1 0\n1\n', 3, 'leading zero'),
    'header-overflow': (b'aag 18446744073709551616 0 0 1 0\n1\n', 5, 'uint64'),
    'literal-overflow': (b'aag 0 0 0 1 0\n18446744073709551616\n', 5, '[output]'),
    'wide-literal': (b'aag 0 0 0 1 0\n4294967296\n', 3, '[output]'),
    'M-limit': (b'aag 69633 0 0 1 0\n1\n', 5, '[M]'),
    'I-limit': (b'aag 4097 4097 0 1 0\n1\n', 5, '[I]'),
    'O-limit': (b'aag 0 0 0 4097 0\n1\n', 5, '[O]'),
    'A-limit': (b'aag 65537 0 0 1 65537\n1\n', 5, '[A]'),
    'impossible-counts': (b'aag 1 1 0 1 1\n2\n2\n4 2 2\n', 3, 'too few IDs'),
    'sparse': (b'aag 5 1 0 1 0\n10\n10\n', 4, 'sparse IDs'),
    'unsorted-inputs': (b'aag 2 2 0 1 0\n4\n2\n2\n', 4, '[order]'),
    'unsorted-gates': (b'aag 2 0 0 1 2\n4\n4 1 1\n2 0 1\n', 4, '[order]'),
    'acyclic-forward': (b'aag 2 0 0 1 2\n2\n2 1 5\n4 0 1\n', 4, '[order]'),
    'negative-input': (b'aag 1 1 0 1 0\n3\n2\n', 3, 'positive variable'),
    'constant-input': (b'aag 1 1 0 1 0\n0\n2\n', 3, 'positive variable'),
    'output-reference': (b'aag 1 1 0 1 0\n2\n4\n', 3, 'line 3 [output]'),
    'undefined-fanin': (b'aag 1 0 0 1 1\n2\n2 1 4\n', 3, '[rhs1]'),
    'negative-lhs': (b'aag 1 0 0 1 1\n2\n3 1 0\n', 3, '[lhs]'),
    'constant-lhs': (b'aag 1 0 0 1 1\n2\n0 1 0\n', 3, '[lhs]'),
    'duplicate-input': (b'aag 2 2 0 1 0\n2\n2\n4\n', 3, 'duplicate variable'),
    'duplicate-cross-kind': (b'aag 2 1 0 1 1\n2\n2\n2 1 0\n', 3, 'duplicate variable'),
    'duplicate-gate-id': (b'aag 2 0 0 1 2\n2\n2 1 1\n2 1 1\n', 3, 'duplicate variable'),
    'self-dependency': (b'aag 1 0 0 1 1\n2\n2 3 1\n', 3, 'depends on itself'),
    'dead-cycle': (b'aag 2 0 0 1 2\n1\n2 5 1\n4 1 2\n', 3, 'cycle'),
    'truncated-records': (b'aag 2 1 0 1 1\n2\n2\n', 3, 'line 4 [AND]'),
    'short-and': (b'aag 1 0 0 1 1\n2\n2 1\n', 3, 'missing token'),
    'extra-and': (b'aag 1 0 0 1 1\n2\n2 1 0 1\n', 3, 'extra token'),
    'extra-record': (b'aag 0 0 0 1 0\n1\n0\n', 3, 'unexpected trailing'),
    'binary': (b'aig 0 0 0 1 0\n1\n', 4, 'binary AIGER'),
    'latch': (b'aag 1 0 1 1 0\n2 2\n2\n', 4, 'sequential'),
    'property': (b'aag 0 0 0 1 0 0 0 0 0\n1\n', 4, 'property fields'),
    'symbol': (b'aag 0 0 0 1 0\n1\no0 output\n', 4, 'symbol'),
    'comment': (b'aag 0 0 0 1 0\n1\nc\nhuman text\n', 4, 'comment'),
    'bad-symbol': (b'aag 0 0 0 1 0\n1\noZ output\n', 3, 'unexpected trailing'),
    'zero-output': (b'aag 0 0 0 0 0\n', 4, 'zero output'),
    'no-final-LF': (b'aag 0 0 0 1 0\n1', 3, 'missing final LF'),
    'CRLF': (b'aag 0 0 0 1 0\r\n1\r\n', 3, 'printable ASCII'),
    'tab': (b'aag\t0 0 0 1 0\n1\n', 3, 'printable ASCII'),
    'non-ascii': (b'aag 0 0 0 1 0\n\xff\n', 3, 'printable ASCII'),
    'BOM': (b'\xef\xbb\xbfaag 0 0 0 1 0\n1\n', 3, 'printable ASCII'),
    'NUL': (b'aag 0 0 0 1 0\n1\n\0', 3, 'printable ASCII'),
    'blank-line': (b'aag 0 0 0 1 0\n1\n\n', 3, 'unexpected trailing'),
    'leading-space': (b' aag 0 0 0 1 0\n1\n', 3, 'one space'),
    'double-space': (b'aag 0  0 0 1 0\n1\n', 3, 'one space'),
    'trailing-space': (b'aag 0 0 0 1 0\n1 \n', 3, 'one space'),
    'line-128': (b'aag 0 0 0 1 0\n' + b'0' * 127 + b'\n', 3, 'leading zero'),
    'line-129': (b'aag 0 0 0 1 0\n' + b'0' * 128 + b'\n', 5, 'byte limit'),
    'huge-token': (b'aag ' + b'9' * 10000 + b' 0 0 1 0\n1\n', 5, 'byte limit'),
}


def parser(run):
    for name, (content, code, detail) in PARSER_CASES.items():
        run.cli('validate', run.file('parser.aag', content), code=code, diagnostic=detail)
        run.passed(name, exit=code)
    run.cli('validate', run.path / 'absent.aag', code=6, diagnostic='regular file')
    run.cli('validate', run.path, code=6, diagnostic='regular file')
    run.passed('regular-file-only')
    with (run.path / 'oversize.aag').open('wb') as file:
        file.write(b'x\n')
        file.truncate(8 * 1024 * 1024)
    run.cli('validate', file.name, code=3, diagnostic='identifier')
    with open(file.name, 'ab') as file:
        file.write(b'x')
    run.cli('validate', file.name, code=5, diagnostic='8 MiB')
    run.passed('file-size-boundary', bytes=8 * 1024 * 1024 + 1)
    count = 65536
    forwards = [(2 * (j + 2), 1) for j in range(count - 1)]
    path = run.file('long-cycle.aag', aag(0, [1], forwards + [(2, 1)]))
    run.cli('validate', path, code=3, diagnostic='cycle')
    path = run.file('long-forward.aag', aag(0, [1], forwards + [(1, 1)]))
    run.cli('validate', path, code=4, diagnostic='[order]')
    run.passed('deep-nontopological', gates=count)


def semantic(run):
    for path, width, rows in ((FIX / 'baseline.aag', 4, BASE_ROWS),
                              (FIX / 'constants.aag', 0, ('0101',)),
                              (OLD / 'original.aag', 3, ('0101','0101','0001','0001','0101','1101','1001','1001'))):
        domain = assignments(width)
        require(len(rows) == len(domain), f'{path}: incomplete independent truth table')
        for bits, output in zip(domain, rows):
            run.cli('eval', path, bits, stdout=output + '\n')
        run.passed(path.stem + '-rows', assignments=len(rows))
    for literal in (0, 1):
        path = run.file('single.aag', aag(0, [literal], []))
        run.cli('eval', path, '', stdout=f'{literal}\n')
        copy = run.path / 'single-copy.aag'
        run.cli('serialize', path, copy)
        require(path.read_bytes() == copy.read_bytes(), 'constant single-output round trip')
    run.passed('single-output-constants', assignments=2)
    for bits in ('101', '10101', '10x1', '10 1', ''):
        run.cli('eval', FIX / 'baseline.aag', bits, code=2, diagnostic='exactly 4 bits')
    run.cli('eval', FIX / 'constants.aag', '0', code=2, diagnostic='exactly 0 bits')
    run.passed('assignment-rejections', assignments=6)
    # All profile count caps at once. Gates are a chain rooted at the last PI.
    inputs, count, output_count = 4096, 65536, 4096
    chain = [(2 * (inputs + j), 1) for j in range(count)]
    path = run.file('full.aag', aag(inputs, [2 * (inputs + count) + 1] * output_count, chain))
    run.cli('eval', path, '0' * (inputs - 1) + '1', stdout='0' * output_count + '\n')
    run.cli('inspect', path, stdout=f'inputs={inputs}\noutputs={output_count}\ndefined_ands={count}\nreachable_ands={count}\n')
    destination = run.path / 'full-copy.aag'
    run.cli('serialize', path, destination)
    require(path.read_bytes() == destination.read_bytes(), 'max-count round trip')
    run.passed('at-all-count-caps', inputs=inputs, outputs=output_count, gates=count, bytes=path.stat().st_size)


def generated(seed):
    rng = random.Random(seed)
    width = 0 if seed in (613, 641, 677) else rng.randint(2, 4)
    rows = assignments(width)
    mask = (1 << len(rows)) - 1
    # Each Python integer encodes an entire truth column. Generator edge choices
    # use node indices and signs separately from their eventual on-disk encoding.
    columns = [0] + [sum((row[k] == '1') << j for j, row in enumerate(rows)) for k in range(width)]
    edges = []

    def column(edge):
        index, negated = edge
        return mask ^ columns[index] if negated else columns[index]

    def append(left, right):
        edges.append((left, right))
        columns.append(column(left) & column(right))
        return len(columns) - 1

    active = list(range(max(width, 1)))  # Intentionally exclude the last input.
    leaf = (int(width > 0), False)
    shared = append(leaf, (0, True))
    duplicate = append(leaf, (0, True))
    left = append((shared, False), leaf)
    right = append((shared, True), (duplicate, False))
    root = append((left, False), (right, True))
    active.extend(range(shared, root + 1))
    for _ in range(rng.randint(0, 20)):
        pair = [(rng.choice(active), bool(rng.getrandbits(1))) for _ in range(2)]
        active.append(append(*pair))
    outputs = [(root, False), (duplicate, True), (root, False), (rng.choice(active), True), (0, False)]
    append((root, True), (0, False))  # Dead suffix.
    expected = [''.join(str((column(out) >> j) & 1) for out in outputs) for j in range(len(rows))]
    return width, rows, expected, outputs, edges


def roundtrip(run):
    target = run.path / 'out.aag'
    repeated = run.path / 'repeated.aag'
    for source in (FIX / 'baseline.aag', FIX / 'constants.aag', FIX / 'wide.aag', OLD / 'original.aag'):
        run.cli('serialize', source, target)
        run.cli('serialize', source, repeated)
        require(source.read_bytes() == target.read_bytes() == repeated.read_bytes(), f'{source}: unstable bytes')
        run.cli('serialize', target, target)
        require(source.read_bytes() == target.read_bytes(), f'{source}: same-path round trip')
        run.passed(source.stem + '-bytes')
    run.cli('inspect', FIX / 'baseline.aag', stdout='inputs=4\noutputs=7\ndefined_ands=7\nreachable_ands=5\n')
    run.cli('serialize', FIX / 'baseline.aag', target)
    records = target.read_text().splitlines()
    require(list(map(int, records[5:12])) == [10,4,19,1,10,0,12] and
            [tuple(map(int, row.split())) for row in records[12:]] ==
            [(10,2,5), (12,2,5), (14,10,10), (16,11,6), (18,15,17), (20,1,1), (22,6,0)],
            'raw baseline declaration structure')
    run.passed('baseline-preservation')
    old_bytes = target.read_bytes()
    invalid = run.file('bad.aag', b'aag 0 0 0 1 0\n1')
    run.cli('serialize', invalid, target, code=3, diagnostic='missing final LF')
    require(target.read_bytes() == old_bytes, 'bad input replaced valid output')
    blocked = run.path / 'blocked.aag'
    blocked.mkdir()
    marker = blocked / 'keep'
    marker.write_text('existing')
    run.cli('serialize', FIX / 'baseline.aag', blocked, code=6, diagnostic='[publish]')
    require(marker.read_text() == 'existing' and not list(run.path.glob('.stage1-write-*')),
            'publish failure damaged destination or leaked staging')
    run.passed('transaction-failure')

    with ThreadPoolExecutor(max_workers=2) as pool:
        sources = (FIX / 'baseline.aag', FIX / 'constants.aag')
        futures = [pool.submit(run.cli, 'serialize', source, target) for source in sources]
        for result in futures:
            result.result()
    require(target.read_bytes() in [path.read_bytes() for path in sources] and
            not list(run.path.glob('.stage1-write-*')), 'concurrent writers left a mixed or staged artifact')
    run.passed('concurrent-publication')

    seeds = [17, 71, 113, 179, 223, 257, 313, 383, 431, 487, 541, 599, 613, 641, 677]
    literal = lambda edge: 2 * edge[0] + edge[1]
    for seed in seeds:
        width, rows, expected, outputs, edges = generated(seed)
        output_bytes = list(map(literal, outputs))
        gates = [(literal(first), literal(second)) for first, second in edges]
        raw = aag(width, output_bytes, gates)
        source = run.file('random.aag', raw)
        run.cli('serialize', source, target)
        require(raw == target.read_bytes(), f'seed {seed}: unstable round trip')
        metamorphic = run.file('metamorphic.aag', aag(width, output_bytes,
                               [(right, left) for left, right in gates] + [(0, 1)]))
        # Compare both exact serialization and a commuting-fanin/dead-cone variant to independent columns.
        for bits, output in zip(rows, expected):
            run.cli('eval', target, bits, stdout=output + '\n')
            run.cli('eval', metamorphic, bits, stdout=output + '\n')
        run.passed(f'seed-{seed}', assignments=len(rows), gates=len(gates))


def main():
    parser_args = argparse.ArgumentParser()
    parser_args.add_argument('binary', type=Path)
    parser_args.add_argument('groups', nargs='+', choices=('parser', 'semantic', 'roundtrip'))
    args = parser_args.parse_args()
    with tempfile.TemporaryDirectory(prefix='stage1-tests-') as work:
        runner = Runner(args.binary.resolve(), Path(work))
        for name in args.groups:
            runner.results = []
            globals()[name](runner)
            print(json.dumps({'group': name, 'checks': runner.results}, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
