"""Qualified Yosys script and actual imported-port, comparator and transcript audits."""
from collections import Counter
import re

from verification.common import load_json, require

SAT = 'SAT solving finished - model found:'
UNSAT = 'SAT solving finished - no model found.'
UNKNOWN = 'SAT solving finished - unknown.'
TIMED_OUT = 'Interrupted SAT solver: TIMEOUT!'
ARMS = ('gold', 'candidate')


def names(i, o):
    return {**{f'$aiger$i{k+1}': f'p{k}' for k in range(i)},
            **{f'$aiger$o{k}': f'q{k}' for k in range(o)}}


def script(i, o, seconds, marker):
    lines = ['read_aiger -module_name gold /w/original.aag',
             'read_aiger -module_name candidate /w/candidate.aag', 'write_json /w/import.json']
    for arm in ARMS:
        lines.append('cd ' + arm)
        lines.extend(f'rename {raw} {alias}' for raw, alias in names(i, o).items())
        lines.append('cd ..')
    lines.extend(('check -assert', 'miter -equiv -make_outputs -make_outcmp gold candidate comparison',
                  'write_json /w/miter.json', 'flatten comparison', 'check -assert comparison',
                  f'sat -timeout {seconds} -set-def-inputs -set trigger 1 -show-inputs -show trigger '
                  '-dump_json /w/model.json comparison', f'log {marker}'))
    return '\n'.join(lines) + '\n'


def ports(module, inputs, outputs):
    expected = {**dict.fromkeys(inputs, 'input'), **dict.fromkeys(outputs, 'output')}
    ports = module['ports']
    require(set(ports) == set(expected), 'missing or extra port')
    bits = {}
    for name, direction in expected.items():
        p = ports[name]
        bit, = p['bits']
        require(p['direction'] == direction and not any(p.get(k) for k in ('offset', 'upto', 'signed')),
                'unexpected direction or port layout')
        require(type(bit) is int or (direction == 'output' and bit in ('0', '1')), 'non-Boolean port')
        bits[name] = bit
    require(len({bits[p] for p in inputs}) == len(inputs), 'aliased primary inputs')
    return bits


def audit(work, i, o, stdout):
    p = [f'p{k}' for k in range(i)]
    q = [f'q{k}' for k in range(o)]
    mapping = names(i, o)
    imported = load_json(work/'import.json')['modules']
    design = load_json(work/'miter.json')['modules']
    require(set(imported) == set(ARMS) and set(design) == {*ARMS, 'comparison'}, 'module identities')
    renames = []
    positional = {}
    for arm in ARMS:
        # Derive expected raw names here from the format, independently of script iteration.
        raw_inputs = [f'$aiger$i{k}' for k in range(1, i+1)]
        raw_outputs = [f'$aiger$o{k}' for k in range(o)]
        raw_bits = ports(imported[arm], raw_inputs, raw_outputs)
        renamed = ports(design[arm], p, q)
        require(all(cell['type'] in ('$_AND_', '$_NOT_') for cell in imported[arm]['cells'].values()),
                'unsupported imported cell')
        positional[arm] = {}
        for raw, alias in zip(raw_inputs + raw_outputs, p + q):
            require(mapping[raw] == alias, 'incorrect positional rename')
            renames.append(f'Renaming wire {raw} to {alias} in module {arm}.')
            positional[arm][alias] = dict(imported_name=raw, imported_bit=raw_bits[raw],
                                          renamed_bit=renamed[alias])
    require(Counter(renames) == Counter(line for line in stdout.splitlines() if line.startswith('Renaming wire ')),
            'executed positional renames disagree')
    wrapper = design['comparison']
    mi = ['in_'+name for name in p]
    cmp = ['cmp_'+name for name in q]
    bits = ports(wrapper, mi, ['trigger', *cmp, *(s+'_'+n for s in ('gold', 'gate') for n in q)])
    require(all(type(x) is int for x in bits.values()) and len(set(bits.values())) == len(bits),
            'wrapper ports must be distinct scalar wires')
    cells = wrapper['cells'].copy()
    for side, model in zip(('gold', 'gate'), ARMS):
        cell = cells.pop(side)
        expected = {pin: [bits['in_'+pin]] for pin in p}
        expected.update({out: [bits[side+'_'+out]] for out in q})
        require(cell['type'] == model and cell['connections'] == expected, 'wrong instance pin map')

    by_type = {}
    for cell in cells.values():
        con = cell['connections']
        params = cell['parameters']
        require(all(int(params[pin+'_WIDTH'], 2) == len(wires) for pin, wires in con.items()),
                'inconsistent miter cell width')
        by_type.setdefault(cell['type'], []).append(con)
    eqs = by_type.pop('$eqx')
    expected_eq = {(bits['gold_'+out], bits['gate_'+out], bits['cmp_'+out]) for out in q}
    actual_eq = set()
    for con in eqs:
        require(set(con) == {'A', 'B', 'Y'} and all(len(v) == 1 for v in con.values()), 'comparator widths')
        actual_eq.add(tuple(con[pin][0] for pin in ('A', 'B', 'Y')))
    require(len(eqs) == o and actual_eq == expected_eq, 'incomplete or incorrect output comparators')
    comparator_bits = [bits[name] for name in cmp]
    if o > 1:
        reduce, = by_type.pop('$reduce_and')
        require(set(reduce) == {'A', 'Y'} and sorted(reduce['A']) == sorted(comparator_bits),
                'trigger omits or repeats an output')
        intermediate, = reduce['Y']
        require(type(intermediate) is int and intermediate not in bits.values(), 'invalid trigger intermediate')
    else:
        intermediate, = comparator_bits
    inv, = by_type.pop('$not')
    require(not by_type and inv == {'A': [intermediate], 'Y': [bits['trigger']]}, 'wrong mismatch trigger')
    return positional, len(expected_eq)


def classify(proc, model, marker, inputs):
    if proc['state'] == 'TIMEOUT':
        return 'TIMEOUT'
    if proc['state'] != 'EXITED' or proc['exit'] != 0 or proc['stderr']:
        return 'ERROR'
    log = proc['stdout']
    lines = log.splitlines()
    if re.search(r'^\s*(?:warning|error|fatal):', log, re.I | re.M):
        return 'ERROR'
    if not log.endswith('\n') or lines.count(marker) != 1 or log.rstrip().splitlines()[-1] != marker:
        return 'ERROR'
    settings = [line for line in lines if line.startswith(('Import set-constraint:', 'Final constraint equation:'))]
    defs = [line for line in lines if line.startswith('Import def constraint')]
    problems = [line for line in lines if line.startswith('Solving problem')]
    terminals = [line for line in lines if line.strip().lower().startswith(('sat solving', 'sat proof', 'interrupted sat solver')) or
                 line.strip().lower() in ('sat', 'unsat', 'timeout', 'unknown')]
    if (settings != ["Import set-constraint: \\trigger = 1'1", "Final constraint equation: \\trigger = 1'1"] or
        sorted(defs) != sorted(f'Import def constraint for this timestep: \\in_p{k}' for k in range(inputs)) or
        len(problems) != 1 or not re.fullmatch(r'Solving problem with [1-9]\d* variables and [1-9]\d* clauses\.\.', problems[0]) or
        lines.count('Setting up SAT problem:') != 1 or len(terminals) != 1):
        return 'ERROR'
    terminal, = terminals
    if lines.index(terminal) <= lines.index(problems[0]):
        return 'ERROR'
    tail = [line for line in lines[lines.index(problems[0])+1:] if line.strip()]
    if tail[0] != terminal:
        return 'ERROR'
    if terminal == SAT and model:
        if (len(tail) != inputs+6 or tail[-2] != "Dumping SAT model to WaveJSON file '/w/model.json'." or
            tail[1].split() != ['Signal', 'Name', 'Dec', 'Hex', 'Bin'] or
            not re.fullmatch(r'[ -]+', tail[2])):
            return 'ERROR'
        return 'MODEL'
    if terminal != TIMED_OUT and tail != [terminal, marker]:
        return 'ERROR'
    if model:
        return 'ERROR'
    return {UNSAT: 'EQUIVALENT', UNKNOWN: 'UNKNOWN', TIMED_OUT: 'TIMEOUT', 'SAT solving timed out.': 'TIMEOUT'}.get(terminal, 'ERROR')


def witness(path, i, stdout=None):
    values = {}
    for signal in load_json(path)['signal']:
        name, wave = signal['name'], signal['wave']
        require(name not in values and wave in ('04', '14'), 'invalid or duplicate model value')
        values[name] = wave[0]
    inputs = [f'in_p{k}' for k in range(i)]
    require(set(values) == {'trigger', *inputs} and values['trigger'] == '1', 'incomplete or unasserted model')
    if stdout is not None:
        table = stdout.split(SAT)[1].split('Dumping SAT model')[0].strip().splitlines()[2:]
        observed = {}
        for row in table:
            signal, decimal, hexadecimal, binary = row.split()
            require(signal.startswith(chr(92)) and signal[1:] not in observed and decimal == hexadecimal == binary,
                    'inconsistent model table')
            observed[signal[1:]] = binary
        require(observed == values, 'WaveJSON model disagrees with raw solver output')
    return ''.join(values[name] for name in inputs)
