"""Secondary qualification paths. Call only on exact, already admitted snapshots."""
from itertools import product
from pathlib import Path
import re

from equivalence.verify import Run, require, replay, sha


def truth_columns(data):
    """Bit j in a column is the value at the jth lexicographic Boolean tuple."""
    header, *records = data.splitlines()
    _, _, pi, _, po, gates = header.split()
    count, width, size = int(pi), int(po), int(gates)
    require(count <= 12 and size <= 2048, 'exhaustive qualification bound')
    rows = list(product((0, 1), repeat=count))
    mask = (1 << len(rows)) - 1
    # Index by complete literal, explicitly store the complement of each column.
    columns = {0: 0, 1: mask}
    for k, record in enumerate(records[:count]):
        literal = int(record)
        col = sum(row[k] << j for j, row in enumerate(rows))
        columns[literal], columns[literal+1] = col, mask ^ col
    for record in records[count+width:]:
        lhs, left, right = map(int, record.split())
        col = columns[left] & columns[right]
        columns[lhs], columns[lhs+1] = col, mask ^ col
    return len(rows), [columns[int(record)] for record in records[count:count+width]]


def exhaustive(gold, candidate):
    rows, left = truth_columns(gold)
    other_rows, right = truth_columns(candidate)
    require(other_rows == rows and len(left) == len(right), 'exhaustive interface')
    differences = 0
    for a, b in zip(left, right):
        differences |= a ^ b
    first = (differences & -differences).bit_length() - 1
    width = rows.bit_length() - 1
    bits = (format(first, f'0{width}b') if width else '') if differences else None
    return dict(status='NON_EQUIVALENT' if differences else 'EQUIVALENT', rows=rows,
                differing_rows=differences.bit_count(), outputs=len(left), first_assignment=bits)


def z3_query(gold, candidate):
    # Decode each side directly, using explicit defining IDs as keys. There is
    # no input from Yosys, its miter JSON, the truth columns or native inspection.
    def encode(data, side):
        rows = iter(data.decode('ascii').splitlines())
        _, _, n, _, o, a = next(rows).split(' ')
        input_names = [f'x{k}' for k in range(int(n))]
        names = {0: 'false'}
        for symbol in input_names:
            names[int(next(rows)) // 2] = symbol
        outputs = [int(next(rows)) for _ in range(int(o))]
        definitions = []
        def term(literal):
            var = names[literal // 2]
            return f'(not {var})' if literal % 2 else var
        for _ in range(int(a)):
            lhs, left, right = map(int, next(rows).split(' '))
            var = f'{side}{lhs // 2}'
            definitions.extend((f'(declare-const {var} Bool)',
                                f'(assert (= {var} (and {term(left)} {term(right)})))'))
            names[lhs // 2] = var
        require(next(rows, None) is None, 'Z3 record count')
        return input_names, definitions, list(map(term, outputs))
    xs, f, fs = encode(gold, 'f')
    ys, g, gs = encode(candidate, 'g')
    require(xs == ys and len(fs) == len(gs) and fs, 'Z3 interface')
    deltas = [f'(xor {left} {right})' for left, right in zip(fs, gs)]
    body = ['(set-logic QF_UF)', *(f'(declare-const {x} Bool)' for x in xs), *f, *g,
            '(assert (or ' + ' '.join(deltas) + '))', '(check-sat)']
    return '\n'.join(body) + '\n', xs, len(fs)


def z3_check(run: Run, tool, native):
    work = run.work
    source = [(work/name).read_bytes() for name in ('original.aag', 'candidate.aag')]
    query, inputs, outputs = z3_query(*source)
    def solve(name, script):
        path = work / (name + '.smt2')
        path.write_text(script, encoding='ascii')
        proc = run.process(name, [tool, '-T:8', '-smt2', path.name], 15)
        run.clean(proc)
        return proc['stdout']
    answer = solve('z3-decision', query)
    require(answer in ('sat\n', 'unsat\n'), 'inconclusive or ambiguous Z3 response')
    row = dict(status='EQUIVALENT', outputs=outputs, query_sha256=sha(work/'z3-decision.smt2'),
               tool_sha256=sha(Path(tool)))
    if answer == 'sat\n':
        bits = ''
        if inputs:
            model = solve('z3-model', query + '(get-value (' + ' '.join(inputs) + '))\n')
            match = re.fullmatch(r'sat\s+\(\s*((?:\(x[0-9]+ (?:true|false)\)\s*)+)\)\s*', model)
            require(match is not None, 'incomplete Z3 model')
            values = re.findall(r'\((x[0-9]+) (true|false)\)', match.group(1))
            require([name for name, _ in values] == inputs, 'Z3 model input identity')
            bits = ''.join('1' if value == 'true' else '0' for _, value in values)
        row.update(status='NON_EQUIVALENT', replay=replay(run, native, bits, len(inputs), outputs, 'z3'))
    return row
