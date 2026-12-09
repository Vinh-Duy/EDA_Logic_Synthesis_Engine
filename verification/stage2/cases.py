"""Fixed Stage 2 qualification cases. No production equivalence interface."""
import difflib
from itertools import product
from pathlib import Path

from common import FIXTURES, OLD, ROOT, healthy, json_file, load_json, require, run, sha
from qualify import SAT, UNSAT, Suite, classify, shape
from check_graph import ROWS, SHARING

CASES = {'baseline': (FIXTURES/'baseline.aag', (4, 7)), 'sharing': (SHARING, (3, 17)),
         'constants': (FIXTURES/'constants.aag', (0, 4)), 'wide': (FIXTURES/'wide.aag', (12, 12)),
         'original': (OLD/'original.aag', (3, 4))}


def process(log, argv, cwd, deadline=30, **env):
    proc = run(argv, cwd, deadline, **env)
    json_file(log, proc)
    require(healthy(proc) and not proc['stderr'], f'process failed, see {log}')
    return proc


def model_rows(path):
    """Independent truth columns from actual AAG bytes, indexed by numeric input tuple."""
    data = path.read_bytes()
    i, o = shape(data)
    require(i <= 3, 'fixed small truth-column oracle')
    rows = list(product((False,True), repeat=i))
    mask = (1 << len(rows))-1
    values = {0:0}
    for pin in range(i):
        values[2*(pin+1)] = sum(int(row[pin]) << k for k,row in enumerate(rows))
    lines = data.decode('ascii').splitlines()[1+i:]
    def read(literal):
        return values[literal & ~1] ^ (mask if literal & 1 else 0)
    for row in lines[o:]:
        lhs, left, right = map(int,row.split())
        values[lhs] = read(left) & read(right)
    columns = [read(int(slot)) for slot in lines[:o]]
    return [''.join(str((col >> k) & 1) for col in columns) for k in range(len(rows))]


def expected_mutation(label, bits):
    a,b,_ = map(int,bits)
    p = a & b
    gold = ROWS[2*a+b]
    if label == 'strip-key-phase':
        return ''.join(map(str, (p,1-p,p,p,p,p,p,1-p,p,p,p,p,0,0,1,0,1-p)))
    if label == 'lose-output-phase':
        return ''.join(str(1-int(bit)) if k in (1,7,14,16) else bit for k,bit in enumerate(gold))
    require(label == 'wrong-reuse', 'unexpected semantic mutant')
    return gold[:7] + str(1-p) + gold[8:]


def check_classifier(directory, positive):
    proc = load_json(positive/'process.json')
    for name, terminals, model in [
            ('timeout-plus-unsat', ['SAT solving timed out.', UNSAT], False),
            ('timeout-plus-sat', ['SAT solving timed out.', SAT], True),
            ('timeout-plus-unknown', ['SAT solving timed out.', 'SAT solving finished - unknown.'], False),
            ('malformed-plus-unsat', [UNSAT, 'SAT solving returned malformed data'], False)]:
        record = {**proc, 'stdout':proc['stdout'].replace(UNSAT,'\n'.join(terminals))}
        actual = classify(record,model)
        json_file(directory/(name+'.json'), {'synthetic':True, 'process':record, 'witness_exists':model, 'actual':actual})
        require(actual == 'ERROR', name)


def fixed_z3(directory, z3, emitted):
    # Consume the emitted sharing circuit, and compare to a sum of minterms
    # specified by the four handwritten 17-output rows (the third PI is unused).
    data = emitted.read_bytes()
    require(shape(data) == (3,17), 'unexpected Z3 fixture')
    lines = data.decode('ascii').splitlines()
    script = ['(set-logic QF_UF)', '(define-fun n0 () Bool false)']
    script += [f'(declare-const n{i} Bool)' for i in (1,2,3)]
    def literal(x):
        return f'(not n{x//2})' if x & 1 else f'n{x//2}'
    for gate in lines[21:]:
        lhs, left, right = map(int,gate.split())
        script.append(f'(define-fun n{lhs//2} () Bool (and {literal(left)} {literal(right)}))')
    unequal = []
    for k,slot in enumerate(lines[4:21]):
        terms = [f'(and {literal(2 if j & 2 else 3)} {literal(4 if j & 1 else 5)})'
                 for j,row in enumerate(ROWS) if row[k]=='1']
        spec = '(or '+' '.join(terms)+')' if terms else 'false'
        unequal.append(f'(xor {literal(int(slot))} {spec})')
    script += ['(assert (or '+' '.join(unequal)+'))','(check-sat)']
    query = directory/'sharing.smt2'
    query.write_text('\n'.join(script)+'\n')
    proc = process(directory/'z3-sharing.json', [z3,'-T:5','-smt2',query], directory)
    require(proc['stdout'].splitlines()==['unsat'], 'Z3 failed to validate all sharing outputs')
    return {'input_sha256':sha(emitted), 'query_sha256':sha(query), 'outputs':17, 'result':'unsat'}


def qualified_cases(binary, directory, yosys, z3):
    suite = Suite(binary,directory,yosys)
    emitted = directory/'emitted'
    emitted.mkdir()
    for name,(raw,arity) in CASES.items():
        before = sha(raw)
        candidate = emitted/(name+'.aag')
        process(emitted/(name+'.json'),[binary,'hash',raw,candidate],ROOT)
        info = process(emitted/(name+'-metrics.json'),[binary,'inspect-hash',raw],ROOT)
        require(sha(raw)==before and info['stdout'].startswith('raw inputs='), 'raw changed or missing metrics')
        suite.compare(name,raw,candidate,arity)
    check_classifier(directory,directory/'baseline')
    json_file(directory/'z3-result.json',fixed_z3(directory,z3,emitted/'sharing.aag'))
    return suite


def mutate(suite, scratch, cxx):
    original = (ROOT/'src/hashed_aig.cpp').read_text()
    variants = {
        'force-collision': ('static_cast<std::size_t>(bits ^ (bits >> 33))','static_cast<std::size_t>(bits & 0u)'),
        'miss-commutativity': ('if (left < right) std::swap(left, right);','// preserve the incoming order'),
        'strip-key-phase': ('if (left < right)', 'left &= ~1u; right &= ~1u;\n    if (left < right)'),
        'lose-output-phase': ('outputs.push_back(translate(mapping, slot))','outputs.push_back(translate(mapping, slot) & ~1u)'),
        'wrong-reuse': ('mapping.push_back(entry->second)','mapping.push_back(inserted ? entry->second : positive_literal(inputs + 1))'),
        'collapse-repeated-pins': ('++source.gate_pins;', 'if (pin == 0 || id != node_id(pins[0])) ++source.gate_pins;'),
    }
    controls = {}
    emitted = suite.directory/'emitted'
    raw, arity = CASES['sharing']
    for name,(old,new) in variants.items():
        work = suite.directory/('build-'+name)
        work.mkdir()
        require(original.count(old)==1, 'mutant source drift: '+name)
        modified = original.replace(old,new)
        (work/'change.diff').write_text(''.join(difflib.unified_diff(original.splitlines(True),modified.splitlines(True),
                                       fromfile='src/hashed_aig.cpp',tofile='mutant/hashed_aig.cpp')))
        source = scratch/'hashed_aig.cpp'
        source.write_text(modified)
        binary = scratch/name
        main = ROOT/('tests/stage2/unit.cpp' if name=='collapse-repeated-pins' else 'src/main.cpp')
        process(work/'compile.json',[cxx,'-std=c++17','-O2','-Wall','-Wextra','-Werror','-I',ROOT/'src',
                main,ROOT/'src/raw_circuit.cpp',source,'-o',binary], ROOT, 60)
        controls[name] = {'modified_source_sha256':sha(source),'binary_sha256':sha(binary)}
        if name=='collapse-repeated-pins':
            p = run([binary,raw],ROOT,10)
            json_file(work/'test.json',p)
            require(p['state']=='EXITED' and p['exit']==1 and p['stderr']=='pin recount\n','fanout mutant escaped')
            controls[name]['detection']='pin recount'
            continue
        candidate = emitted/(name+'.aag')
        process(work/'hash.json',[binary,'hash',raw,candidate],ROOT)
        if name=='force-collision':
            require(candidate.read_bytes()==(emitted/'sharing.aag').read_bytes(), 'hash collision changed bytes')
            process(work/'inspect.json',[binary,'inspect-hash',raw],ROOT)
            controls[name]['detection']='identical B1 bytes with one bucket'
        elif name=='miss-commutativity':
            p = run([binary,'inspect-hash',raw],ROOT,10)
            json_file(work/'test.json',p)
            require(p['state']=='EXITED' and p['exit']==7 and 'non-normalized fanins' in p['stderr'] and
                    candidate.read_text().splitlines()[0]=='aag 18 3 0 17 15', 'structural mutant escaped')
            suite.compare(name,raw,candidate,arity)
            controls[name]['detection']='non-normalized fanins'
        else:
            gold_rows, candidate_rows = model_rows(raw),model_rows(candidate)
            def replay(bits):
                idx = int(bits,2)
                lhs, rhs = gold_rows[idx],candidate_rows[idx]
                require(lhs==ROWS[idx//2] and rhs==expected_mutation(name,bits), 'replay formula disagrees with bytes')
                return lhs,rhs,[i for i,(a,b) in enumerate(zip(lhs,rhs)) if a!=b]
            rows = [replay(format(i,'03b')) for i in range(8)]
            json_file(work/'independent-rows.json', rows)
            suite.compare(name,raw,candidate,arity,'NON_EQUIVALENT',replay)
            controls[name]['detection']='replayed counterexample'
    json_file(suite.directory/'mutation-controls.json',controls)
    require(set(controls)==set(variants),'incomplete mutants')
