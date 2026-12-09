"""Run Stage 2 qualification in a fresh directory. The optional audit reads a delivered package."""
import argparse
from collections import Counter
from pathlib import Path
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parents[1]/'tests/stage2'))
from common import ROOT, healthy, json_file, load_json, require, run, sha, verify_manifest
import accept as predecessor
from cases import CASES, mutate, qualified_cases

PLAN = HERE/'plan.json'
INPUTS = HERE/'inputs.sha256'
PACKAGE = ROOT/'docs/stage2'
OLD_PACKAGES = {
    ROOT/'docs/stage0': (38,'b3b4e813c8158b6682159033950fbf899a50f26a40ed177dafb8178a580daaf1'),
    ROOT/'docs/stage1': (228,'c7d9728728c4aa12be188b9dea9465663582b61173f0385997b9fca6e57c5292'),
    ROOT/'docs/stage1/evidence/run': (210,'25a0034b04bae571cadbcfaedfb1acf7214742df805af79f40b9b987c8ab0798'),
}


def files(directory):
    return {p for p in directory.rglob('*') if p.is_file()}


def sealed(directory, count=None):
    manifest = directory/'SHA256SUMS'
    checked = verify_manifest(manifest,directory,count)
    require(set(checked)|{manifest}==files(directory), f'manifest coverage mismatch in {directory}')
    return len(checked)


def identities():
    result = {}
    for folder,(count,digest) in OLD_PACKAGES.items():
        require(sha(folder/'SHA256SUMS')==digest,'predecessor manifest changed')
        result[str(folder.relative_to(ROOT))] = sealed(folder,count)
    pinned = verify_manifest(INPUTS, ROOT)
    expected = {ROOT/'Makefile'} | files(ROOT/'src') | files(ROOT/'tests') | files(ROOT/'verification')
    expected = {p for p in expected if '__pycache__' not in p.parts and p.name != '.DS_Store'}-{INPUTS}
    require(set(pinned)==expected, 'source, fixture or plan missing from input manifest')
    return {**result, 'stage2_inputs':len(pinned), 'inputs_sha256':sha(INPUTS)}


def stage1(opts, scratch, out):
    parent = scratch/'predecessor'
    proc = run([opts.python,'-B',ROOT/'verification/accept.py','--build',parent,'--cxx',opts.cxx,
                '--make',opts.make,'--python',opts.python], ROOT, 600)
    json_file(out/'predecessor.json',proc)
    fresh, = parent.glob('accept-*')
    # Preserve raw sub-gate evidence even when a nested gate failed.
    with tarfile.open(out/'predecessor.tar.gz','w:gz') as archive:
        for path in sorted(files(fresh)):
            if 'native' not in path.relative_to(fresh).parts:
                archive.add(path,arcname=str(path.relative_to(fresh)))
    require(healthy(proc),'predecessor acceptance failed')
    plan = load_json(predecessor.PLAN)
    require(load_json(fresh/'gates.json')==dict.fromkeys(plan['gates'],'PASS'),'incomplete predecessor run')
    for test in ('native-tests','sanitizer-tests'):
        record = load_json(fresh/(test+'.json'))
        require(healthy(record) and not record['stderr'], 'predecessor build or test failed')
        predecessor.check_test_results(record['stdout'],plan['tests'])
    results = load_json(fresh/'oracle/results.json')
    predecessor.oracle_evidence(fresh/'oracle',results,plan['oracle'])
    recorded = verify_manifest(fresh/'SHA256SUMS', fresh, 210)
    require(set(recorded)==files(fresh)-files(fresh/'native')-{fresh/'SHA256SUMS'}, 'incomplete Stage 1 logs')
    tools = load_json(fresh/'tool-identities.json')
    retained = load_json(ROOT/'docs/stage1/evidence/run/tool-identities.json')
    for name in ('yosys','z3','yosys_wasm'):
        if name in retained:
            require(tools[name]['sha256']==retained[name]['sha256'], 'unqualified tool '+name)
    json_file(out/'tool-identities.json',tools)
    return tools


def tests(opts, scratch, out, plan, sanitized):
    target = 'sanitize-stage2' if sanitized else 'test-stage2'
    env = dict(ASAN_OPTIONS='halt_on_error=1:abort_on_error=1',
               UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1') if sanitized else {}
    proc = run([opts.make,'--no-print-directory',f'BUILD={scratch}',f'CXX={opts.cxx}',f'PYTHON={opts.python}',
                target], ROOT,240,**env)
    json_file(out/(target+'.json'),proc)
    require(healthy(proc) and not proc['stderr'], f'{target} failed')
    lines = proc['stdout'].splitlines()
    require(all(lines.count(line)==1 for line in plan['unit']), 'missing C++ graph obligations')
    predecessor.check_test_results(proc['stdout'],{'stage2-cli':plan['cli']})
    if sanitized:
        builds = [line for line in lines if ' -o ' in line]
        require(len(builds)==2 and all('-fsanitize=address,undefined' in line and
                '-fno-sanitize-recover=all' in line for line in builds), 'missing sanitizer instrumentation')


def audit_oracle(out, plan):
    directory = out/'oracle'
    results = load_json(directory/'results.json')
    predecessor.oracle_evidence(directory,results,plan['oracle'])
    emitted = directory/'emitted'
    for name, row in results.items():
        source, (_,o) = CASES.get(name, CASES['sharing'])
        require(row['comparators']==o and row['hashes']=={'original.aag':sha(source),
                'candidate.aag':sha(emitted/(name+'.aag'))}, f'{name}: mismatched exact operands or slots')
    controls = load_json(directory/'mutation-controls.json')
    require(set(controls)==set(plan['controls']), 'omitted structural or semantic mutation')
    require(sha(emitted/'force-collision.aag')==sha(emitted/'sharing.aag'), 'forced collision changed output')
    require(sha(emitted/'miss-commutativity.aag')!=sha(emitted/'sharing.aag'), 'structural defect absent')
    z3 = load_json(directory/'z3-result.json')
    proc = load_json(directory/'z3-sharing.json')
    require(z3=={'input_sha256':sha(emitted/'sharing.aag'),'query_sha256':sha(directory/'sharing.smt2'),
                 'result':'unsat','outputs':17} and healthy(proc) and not proc['stderr'] and
            proc['stdout'].splitlines()==['unsat'], 'stale or inconclusive Z3 result')
    for name in ('timeout-plus-sat','timeout-plus-unsat','timeout-plus-unknown','malformed-plus-unsat'):
        require(load_json(directory/(name+'.json'))['actual']=='ERROR','conflicting solver result accepted')
    return dict(Counter(row['actual'] for row in results.values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--make',default='make')
    parser.add_argument('--cxx',default='c++')
    parser.add_argument('--python',default=sys.executable)
    parser.add_argument('--build',type=Path,default=ROOT/'build')
    parser.add_argument('--audit-package',action='store_true')
    opts = parser.parse_args()
    plan = load_json(PLAN)
    if opts.audit_package:
        out = PACKAGE/'evidence/run'
        require(identities()==load_json(out/'identities.json'),'package inputs are stale')
        require(load_json(out/'gates.json')==dict.fromkeys(plan['gates'],'PASS'),'package gates incomplete')
        print(f'{sealed(PACKAGE)} package entries, {sealed(out)} run entries, {audit_oracle(out,plan)}')
        return
    parent = opts.build.resolve()
    parent.mkdir(parents=True,exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='stage2-accept-',dir=parent))
    print(f'Stage 2 evidence directory {out}',flush=True)
    state = predecessor.timeline(out,plan['gates'])
    def gate(name,action):
        require(state[name]=='NOT_RUN','repeated gate')
        try:
            value = action()
        except Exception as error:
            state[name]='FAIL'
            json_file(out/'gates.json',state)
            json_file(out/'failure.json',{'gate':name,'error':str(error)})
            raise
        state[name]='PASS'
        json_file(out/'gates.json',state)
        return value
    initial = gate('integrity-before',identities)
    json_file(out/'identities.json',initial)
    with tempfile.TemporaryDirectory(prefix='eda-stage2-build-') as tmp:
        scratch = Path(tmp).resolve()
        tools = gate('predecessor-acceptance',lambda:stage1(opts,scratch,out))
        native = scratch/'stage2'
        gate('native',lambda:tests(opts,native,out,plan,False))
        gate('asan-ubsan',lambda:tests(opts,native,out,plan,True))
        oracle = out/'oracle'
        oracle.mkdir()
        suite = gate('exact-artifacts',lambda:qualified_cases(native/'aigtool',oracle,
                    tools['yosys']['path'],tools['z3']['path']))
        def controls():
            mutate(suite,scratch,opts.cxx)
            audit_oracle(out,plan)
        gate('mutation-controls',controls)
        def final():
            require(identities()==initial,'sources or predecessor evidence changed')
            require(all(sha(Path(v['path']))==v['sha256'] for v in tools.values()),'tool changed in flight')
        gate('integrity-after',final)
    require(all(value=='PASS' for value in state.values()),'mandatory gate skipped')
    (out/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.relative_to(out)}\n' for p in sorted(files(out))))
    print(f'{len(state)} gates executed and {sealed(out)} evidence entries verified')


if __name__=='__main__':
    main()
