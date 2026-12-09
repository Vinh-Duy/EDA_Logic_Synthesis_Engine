"""Fixed Stage 1 oracle qualification. Never publishes a verified artifact."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import shutil
import sys
import tempfile

from common import FIXTURES, OLD, ROOT, healthy, json_file, load_json, require, resolve_tool, run, sha


class Admission(ValueError):
    pass


def shape(data):
    # An independent grammar/arity guard for small, known qualification files.
    if len(data) > 8192 or not data.endswith(b'\n'):
        raise Admission('truncated or oversized qualification file')
    header, *rows = data[:-1].split(b'\n')
    decimal = rb'(?:0|[1-9][0-9]{0,4})'
    match = re.fullmatch(rb'aag (' + decimal + rb') (' + decimal + rb') 0 (' + decimal +
                         rb') (' + decimal + rb')', header)
    if not match:
        raise Admission('bad qualification header')
    m, i, o, a = map(int, match.groups())
    if m != i + a or o == 0 or len(rows) != i + o + a:
        raise Admission('bad record count')
    for n, row in enumerate(rows):
        size = 1 if n < i + o else 3
        tokens = row.split(b' ')
        if len(tokens) != size or any(not re.fullmatch(decimal, token) for token in tokens):
            raise Admission('bad record tokens')
        lhs, *rhs = map(int, tokens)
        if n < i and lhs != 2 * (n + 1):
            raise Admission('bad input definition')
        if i <= n < i + o and lhs > 2 * m + 1:
            raise Admission('undefined output')
        if n >= i + o:
            if lhs != 2 * (n - o + 1):
                raise Admission('bad or duplicate AND definition')
            if any(x >= lhs for x in rhs):
                raise Admission('undefined or non-earlier fanin')
    return i, o


def raw_names(i, o):
    return {**{f'$aiger$i{k + 1}': f'p{k}' for k in range(i)},
            **{f'$aiger$o{k}': f'q{k}' for k in range(o)}}


def direction_map(inputs, outputs):
    return {**{name: 'input' for name in inputs}, **{name: 'output' for name in outputs}}


def ports(module, expected):
    entries = module['ports']
    require({name: data['direction'] for name, data in entries.items()} == expected, 'invalid port map')
    bits = {}
    for name, data in entries.items():
        require(len(data['bits']) == 1 and not any(data.get(k) for k in ('offset', 'upto', 'signed')),
                f'non-scalar port {name}')
        bit = data['bits'][0]
        require(type(bit) is int or (data['direction'] == 'output' and bit in ('0', '1')),
                f'non-Boolean signal at {name}')
        bits[name] = bit
    inputs = [bits[name] for name, direction in expected.items() if direction == 'input']
    require(len(set(inputs)) == len(inputs), 'aliased input ports')
    return bits


def audit_import(module, mapping, inputs, outputs):
    expected_names = raw_names(len(inputs), len(outputs))
    require(mapping == expected_names, 'incorrect raw-to-positional port mapping')
    expected = {name: 'input' if target in inputs else 'output' for name, target in mapping.items()}
    bits = ports(module, expected)
    return {alias: {'name': raw, 'bit': bits[raw], 'direction': expected[raw]}
            for raw, alias in mapping.items()}


def audit_miter(module, inputs, outputs, models):
    compared = [f'cmp_{q}' for q in outputs]
    expected = direction_map([f'in_{p}' for p in inputs],
                             ['trigger', *compared, *(f'{side}_{q}' for side in ('gold', 'gate') for q in outputs)])
    bits = ports(module, expected)
    require(all(type(bit) is int for bit in bits.values()) and len(set(bits.values())) == len(bits),
            'miter ports must have unique scalar wire bits')
    cells = module['cells']
    for side, model in zip(('gold', 'gate'), models):
        expected_connections = {p: [bits[f'in_{p}']] for p in inputs}
        expected_connections.update({q: [bits[f'{side}_{q}']] for q in outputs})
        require(cells[side]['type'] == model and cells[side]['connections'] == expected_connections,
                f'incorrect {side} pin connections')
    connections = {}
    for name, cell in cells.items():
        if name not in ('gold', 'gate'):
            connections.setdefault(cell['type'], []).append(cell['connections'])
    require(set(connections) == {'$eqx', '$reduce_and', '$not'}, 'unexpected miter cell types')
    equality = connections['$eqx']
    require(len(equality) == len(outputs), 'missing or extra comparator')
    for q in outputs:
        wanted = {'A': [bits[f'gold_{q}']], 'B': [bits[f'gate_{q}']], 'Y': [bits[f'cmp_{q}']]}
        require(wanted in equality, f'missing paired comparator for {q}')
    reduce_cells, not_cells = connections['$reduce_and'], connections['$not']
    require(len(reduce_cells) == len(not_cells) == 1, 'wrong trigger cone')
    conjunction, inverter = reduce_cells[0], not_cells[0]
    require(sorted(conjunction['A']) == sorted(bits[n] for n in compared) and
            len(conjunction['Y']) == 1 and type(conjunction['Y'][0]) is int and
            conjunction['Y'][0] not in bits.values() and
            inverter == {'A': conjunction['Y'], 'Y': [bits['trigger']]}, 'wrong trigger wiring')
    return len(compared)


UNSAT = 'SAT solving finished - no model found.'
SAT = 'SAT solving finished - model found:'


def classify(process, witness_exists):
    if process['state'] == 'TIMEOUT':
        return 'TIMEOUT'
    stdout = process['stdout']
    if not healthy(process) or process['stderr'] or re.search(r'(?mi)^\s*(warning|error):', stdout):
        return 'ERROR'
    lines = stdout.splitlines()
    deadlines = [line for line in lines if re.fullmatch(r'SAT solving timed out\..*', line)]
    results = [line for line in lines if line.startswith('SAT solving finished')]
    terminal_lines = [line for line in lines if line.strip().lower().startswith('sat solving ')]
    if len(terminal_lines) != len(deadlines) + len(results):
        return 'ERROR'
    if deadlines:
        if len(deadlines) == 1 and not witness_exists and not results:
            return 'TIMEOUT'
        return 'ERROR'
    valid_problem = (lines.count('Import set-constraint: \\trigger = 1\'1') == 1 and
                     lines.count('Final constraint equation: \\trigger = 1\'1') == 1 and
                     sum(bool(re.fullmatch(r'Solving problem with [1-9][0-9]* variables and '
                                           r'[1-9][0-9]* clauses\.\.', line)) for line in lines) == 1)
    if not valid_problem:
        return 'ERROR'
    if len(results) == 1 and results[0] == 'SAT solving finished - unknown.' and not witness_exists:
        return 'UNKNOWN'
    if results == [UNSAT] and not witness_exists:
        return 'EQUIVALENT'
    if results == [SAT] and witness_exists:
        return 'MODEL'  # Internal state until audit and independent replay succeed.
    return 'ERROR'


def witness(path, inputs):
    signals = load_json(path)['signal']
    values = {}
    for signal in signals:
        name, wave = signal['name'], signal['wave']
        require(name not in values and re.fullmatch('[01]4', wave), 'bad duplicate or non-Boolean model signal')
        values[name] = wave[0]
    require(set(values) == {'trigger', *(f'in_{p}' for p in inputs)} and values['trigger'] == '1',
            'incomplete or unasserted model')
    return ''.join(values[f'in_{p}'] for p in inputs)


class Suite:
    def __init__(self, binary, directory, yosys):
        self.binary = binary
        self.directory = directory
        self.yosys = yosys
        self.wasm = 'yowasp' in Path(yosys).name
        self.results = {}

    def record(self, label, expected, actual, **evidence):
        require(label not in self.results, 'repeated oracle control')
        self.results[label] = {'expected': expected, 'actual': actual, **evidence}
        json_file(self.directory / 'results.json', self.results)
        require(actual == expected, f'{label}: expected {expected}, got {actual}: {evidence.get("error", "")}')

    def compare(self, label, raw, other, iface, expected='EQUIVALENT', replay=None, reference_module='reference'):
        work = self.directory / label
        work.mkdir()
        src, dst = work / 'original.aag', work / ('reference.v' if other.suffix == '.v' else 'candidate.aag')
        for source, staged in ((raw, src), (other, dst)):
            shutil.copyfile(source, staged)
            require(sha(source) == sha(staged), 'staged artifact diverges from source')
        hashes = {p.name: sha(p) for p in (src, dst)}
        json_file(work / 'inputs.json', {'sha256': hashes, 'source_paths': [str(raw), str(other)], 'arity': iface})
        try:
            if shape(src.read_bytes()) != iface or (dst.suffix == '.aag' and shape(dst.read_bytes()) != iface):
                raise Admission('interface arity mismatch')
        except Admission as error:
            self.record(label, expected, 'ERROR', reason='admission', error=str(error), hashes=hashes)
            return None
        i, o = iface
        inputs, outputs = [f'p{k}' for k in range(i)], [f'q{k}' for k in range(o)]
        prefix = '/probe/' if self.wasm else ''
        scripts = [f'read_aiger -module_name gold {prefix}{src.name}']
        aiger_pair = dst.suffix == '.aag'
        peer = 'candidate' if aiger_pair else reference_module
        scripts.append(f'read_aiger -module_name {peer} {prefix}{dst.name}' if aiger_pair
                       else f'read_verilog {prefix}{dst.name}')
        scripts.append(f'write_json {prefix}import.json')
        mapping = raw_names(i, o)
        for module in (('gold', peer) if aiger_pair else ('gold',)):
            scripts.extend((f'cd {module}', *(f'rename {source} {target}' for source, target in mapping.items()), 'cd ..'))
        scripts.extend(('check -assert', f'miter -equiv -make_outputs -make_outcmp gold {peer} comparison',
                        f'write_json {prefix}miter.json', 'flatten comparison', 'check -assert comparison',
                        f'sat -timeout 5 -set-def-inputs -set trigger 1 -show-inputs -show trigger '
                        f'-dump_json {prefix}model.json comparison'))
        process = run([self.yosys, '-Q', '-T', '-p', '; '.join(scripts)], work, 25,
                      **({'YOWASP_MOUNT': f'/probe={work}'} if self.wasm else {}))
        json_file(work / 'process.json', process)
        trace = work / 'model.json'
        status = classify(process, trace.exists())
        if status not in ('MODEL', 'EQUIVALENT'):
            self.record(label, expected, status, reason='process', hashes=hashes)
            return None
        try:
            require(hashes == {p.name: sha(p) for p in (src, dst)}, 'oracle operand altered')
            imported = load_json(work / 'import.json')['modules']
            checked = load_json(work / 'miter.json')['modules']
            require(set(imported) == {'gold', peer} and set(checked) == {'gold', peer, 'comparison'},
                    'unexpected module set')
            gold = audit_import(imported['gold'], mapping, inputs, outputs)
            if aiger_pair:
                other_ports = audit_import(imported[peer], mapping, inputs, outputs)
            else:
                other_ports = ports(imported[peer], direction_map(inputs, outputs))
            for model in ('gold', peer):
                ports(checked[model], direction_map(inputs, outputs))
            count = audit_miter(checked['comparison'], inputs, outputs, ('gold', peer))
            details = dict(hashes=hashes, gold_ports=gold, candidate_ports=other_ports, comparators=count,
                           imported_sha256=sha(work / 'import.json'), miter_sha256=sha(work / 'miter.json'))
            if status == 'MODEL':
                require(replay is not None, 'unexpected model for positive control')
                bits = witness(trace, inputs)
                lhs, rhs, intended = replay(bits)
                differences = [k for k, (a, b) in enumerate(zip(lhs, rhs)) if a != b]
                require(len(lhs) == len(rhs) == o and differences and set(differences) == set(intended),
                        f'counterexample did not replay as intended: {bits!r}, {lhs!r}, {rhs!r}, {differences}')
                details['replay'] = dict(bits=bits, original=lhs, mutant=rhs, differing_outputs=differences,
                                         model_sha256=sha(trace))
                status = 'NON_EQUIVALENT'
        except (KeyError, TypeError, ValueError, OSError) as error:
            self.record(label, expected, 'ERROR', reason='mapping-or-replay', error=str(error), hashes=hashes)
            return None
        self.record(label, expected, status, **details)
        return checked['comparison']


def baseline(bits):
    a, b, c, _ = map(int, bits)
    f = a & (1 ^ b)
    return ''.join(map(str, [f, b, f | c, 1, f, 0, f]))


def negate(bit):
    return '0' if bit == '1' else '1'


def replace(row, slot, bit):
    return row[:slot] + bit + row[slot + 1:]


def changed(bad, target=None):
    def replay(bits):
        original = baseline(bits)
        mutant = bad(bits, original)
        intended = [k for k in range(len(original)) if original[k] != mutant[k]] if target is None else target
        return original, mutant, intended
    return replay


def mutate(source, dest, transform):
    rows = source.read_text(encoding='ascii').splitlines()
    dest.write_text('\n'.join(transform(rows)) + '\n', encoding='ascii')
    return dest


def controls(suite, emitted, miter):
    fixture = FIXTURES / 'baseline.aag'
    artifacts = suite.directory / 'mutations'
    artifacts.mkdir()

    def swap_inputs(rows):
        def flip(token):
            return str(int(token) ^ 6) if token in ('2', '3', '4', '5') else token
        rows[5:12] = [flip(x) for x in rows[5:12]]
        for j, row in enumerate(rows[12:], 12):
            lhs, left, right = row.split()
            rows[j] = ' '.join((lhs, flip(left), flip(right)))
        return rows

    def edit(label, transform, replay, iface=(4, 7), expected='NON_EQUIVALENT', src=emitted):
        artifact = mutate(src, artifacts / (label + '.aag'), transform)
        suite.compare(label, src, artifact, iface, expected, replay)

    def set_row(rows, index, value):
        rows[index] = value
        return rows

    edit('swap-inputs', swap_inputs, changed(lambda bits, _: baseline(bits[1] + bits[0] + bits[2:])))
    edit('swap-outputs', lambda r: r[:5] + [r[6], r[5]] + r[7:], changed(lambda _, row: row[1]+row[0]+row[2:]))
    for q in range(7):
        edit(f'phase-q{q}', lambda r: set_row(r, 5+q, str(int(r[5+q]) ^ 1)),
             changed(lambda _, row: replace(row, q, negate(row[q])), [q]))
    edit('internal-phase', lambda r: set_row(r, 15, '16 10 6'), changed(lambda _, row: replace(row, 2, row[0]), [2]))
    edit('wrong-remap', lambda r: set_row(r, 11, '16'),
         changed(lambda bits, row: replace(row, 6, str(int(row[0] == '0' and bits[2] == '1'))), [6]))
    constants = suite.directory / 'emitted' / 'constants.aag'
    edit('constant-phase', lambda r: set_row(r, 1, '1'), lambda bits: ('0101', '1101', [0]), (0, 4), src=constants)
    suite.compare('one-row-one-output', OLD / 'original.aag', OLD / 'fault.aag', (3, 4), 'NON_EQUIVALENT',
                  lambda bits: ('1001', '1011', [2]) if bits == '111' else ('0000', '0000', []))

    def missing_input(rows):
        def lower(token):
            value = int(token)
            return str(value - 2 if value >= 10 else value)
        return ['aag 10 3 0 7 7', *rows[1:4], *(' '.join(map(lower, row.split())) for row in rows[5:])]

    for label, change in (
            ('removed-output', lambda r: ['aag 11 4 0 6 7', *r[1:11], *r[12:]]),
            ('extra-output', lambda r: ['aag 11 4 0 8 7', *r[1:12], '1', *r[12:]]),
            ('missing-input', missing_input),
            ('undefined-node', lambda r: set_row(r, 12, '10 2 100')),
            ('duplicate-definition', lambda r: set_row(r, 13, '10 2 5')),
            ('truncated-artifact', lambda r: r[:-1])):
        edit(label, change, None, expected='ERROR')
        item = suite.results[label]
        require(item['reason'] == 'admission', 'intended admission error was missed')
        if label in ('undefined-node', 'duplicate-definition', 'truncated-artifact'):
            proc = run([suite.binary, 'validate', artifacts / (label + '.aag')], ROOT, 10)
            json_file(suite.directory / label / 'production-reject.json', proc)
            marker = {'undefined-node': '[rhs1]', 'duplicate-definition': 'duplicate variable',
                      'truncated-artifact': 'missing record'}[label]
            require(proc['exit'] == 3 and marker in proc['stderr'], f'production did not reject {label}')

    raw_import = load_json(suite.directory / 'baseline-roundtrip' / 'import.json')['modules']['gold']
    inputs, outputs = [f'p{k}' for k in range(4)], [f'q{k}' for k in range(7)]
    wrong = raw_names(4, 7)
    wrong['$aiger$i1'], wrong['$aiger$i2'] = 'p1', 'p0'
    reduced = deepcopy(miter)
    next(cell for cell in reduced['cells'].values() if cell['type'] == '$reduce_and')['connections']['A'].pop()
    for label, action in (
            ('wrong-mapping', lambda: audit_import(raw_import, wrong, inputs, outputs)),
            ('missing-trigger-comparator', lambda: audit_miter(reduced, inputs, outputs, ('gold', 'candidate')))):
        try:
            action()
        except ValueError as error:
            suite.record(label, 'ERROR', 'ERROR', reason='mapping', error=str(error))
        else:
            suite.record(label, 'ERROR', 'EQUIVALENT')

    # Invoke a real failing Yosys command and exercise the actual wall-clock watchdog separately.
    failed = run([suite.yosys, '-Q', '-T', '-p', 'stage1_intentional_unknown_command'], suite.directory, 25)
    timeout = run([sys.executable, '-I', '-c', 'import time; time.sleep(3)'], suite.directory, 0.2)
    require(failed['state'] == 'EXITED' and failed['exit'] not in (None, 0) and 'stage1_intentional' in failed['stderr'],
            'external process failed for the wrong reason')
    json_file(suite.directory / 'process-controls.json', {'actual_yosys_failure': failed, 'simulated_solver_stall': timeout})
    suite.record('oracle-failure', 'ERROR', classify(failed, False), reason='actual external tool error')
    suite.record('oracle-timeout', 'TIMEOUT', classify(timeout, False), reason='actual watchdog on simulated stall')

    # Synthetic parser inputs are labeled and kept outside the real solver transcripts.
    positive = load_json(suite.directory / 'baseline-roundtrip' / 'process.json')
    synthetic = {label: {**positive, 'stdout': stdout, 'exit': code} for label, stdout, code in (
        ('malformed-result', positive['stdout'].replace(UNSAT, 'malformed SAT result'), 0),
        ('ambiguous-result', positive['stdout'] + SAT + '\n', 0),
        ('success-after-error', positive['stdout'], 1),
        ('explicit-unknown', positive['stdout'].replace(UNSAT, 'SAT solving finished - unknown.'), 0))}
    synthetic['stale-witness'] = positive
    json_file(suite.directory / 'synthetic-classifier-controls.json', synthetic)
    for label, process in synthetic.items():
        wanted = 'UNKNOWN' if label == 'explicit-unknown' else 'ERROR'
        suite.record(label, wanted, classify(process, label == 'stale-witness'), reason='synthetic classifier input')


def qualify(binary, directory, yosys):
    suite = Suite(binary, directory, yosys)
    version = run([yosys, '-V'], directory, 25)
    json_file(directory / 'yosys-version.json', {'process': version, 'sha256': sha(Path(yosys))})
    require(healthy(version) and not version['stderr'] and
            re.search(r'^Yosys 0\.71 \(git sha1 b4c586fd3,', version['stdout']), 'unqualified Yosys identity')
    emitted = directory / 'emitted'
    emitted.mkdir()
    baseline_miter = None
    for label, raw, reference, interface in (
            ('baseline', FIXTURES/'baseline.aag', FIXTURES/'baseline.v', (4, 7)),
            ('constants', FIXTURES/'constants.aag', FIXTURES/'constants.v', (0, 4)),
            ('wide', FIXTURES/'wide.aag', FIXTURES/'wide.v', (12, 12)),
            ('original', OLD/'original.aag', OLD/'candidate.v', (3, 4))):
        output = emitted / (label + '.aag')
        process = run([binary, 'serialize', raw, output], ROOT, 10)
        json_file(emitted / (label + '-serialize.json'), process)
        require(healthy(process) and not process['stderr'] and output.is_file() and sha(raw) == sha(output),
                f'bad emitted artifact {label}')
        checked = suite.compare(label+'-roundtrip', raw, output, interface)
        if label == 'baseline':
            baseline_miter = checked
        suite.compare(label+'-reference', raw, reference, interface,
                      reference_module='candidate' if label == 'original' else 'reference')
    suite.compare('factored-positive', OLD / 'original.aag', OLD / 'equivalent.aag', (3, 4))
    controls(suite, emitted / 'baseline.aag', baseline_miter)
    return suite.results


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument('binary', type=Path)
    arg.add_argument('--evidence', type=Path)
    options = arg.parse_args()
    parent = ROOT / 'build'
    parent.mkdir(exist_ok=True)
    destination = options.evidence or Path(tempfile.mkdtemp(prefix='oracle-', dir=parent))
    destination.mkdir(parents=True, exist_ok=not options.evidence)
    results = qualify(options.binary.resolve(), destination.resolve(), resolve_tool('YOSYS', ('yosys', 'yowasp-yosys')))
    print(f'{len(results)} controls recorded in {destination}')


if __name__ == '__main__':
    main()
