"""Fail-closed tests and isolated executable Python mutations of critical decisions."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import inspect
import os
from pathlib import Path
import shutil
import sys
import time
import tempfile
from unittest.mock import patch

from verification.common import json_file, load_json, require, sha
from equivalence import verify as engine, yosys
from equivalence.process import Run, STREAM_LIMIT
from .fixtures import aag, change_output, Pair, E, N
from . import suite, oracles

# Separate obligation inventory catches an omitted test body.
REQUIRED = set('''missing-input extra-input missing-output extra-output invalid unsupported zero-output symbols comments
missing-artifact non-executable incorrect-tool bad-version missing-executable process-exit crash watchdog child-reaped
invalid-text output-limit temp-failure concurrent stale-directory empty-log missing-terminal truncated conflicting-first
conflicting-last actual-timeout-conflict malformed-companion double-solve unknown timeout-spelling real-timeout-spelling
failed-exit stale-model constrained-input missing-model wrong-length nonboolean duplicate-model inconsistent-model replay-failure
wrong-input-map wrong-output-map missing-comparison stale-request bad-digest changed-source missing-obligation in-flight-change changed-artifact-rerun'''.split())

MUTANTS = set('''watchdog-as-equivalent ignore-process-failure prefer-unsat ignore-trigger-coverage ignore-replay
ignore-source-digest ignore-missing-obligation stale-request-id z3-and-of-differences z3-erase-phase z3-wrong-constant
constrained-query swapped-positional-inputs'''.split())


def rejected(fn):
    try:
        fn()
    except (KeyError, ValueError, OSError, IndexError, TypeError) as exc:
        return 'REJECTED: ' + str(exc)
    return 'ACCEPTED'


def controls(out, semantic, native):
    out.mkdir()
    records, mutants = {}, {}
    def record(label, actual, expected, **details):
        require(label not in records, 'duplicate control')
        records[label] = dict(actual=actual, expected=expected, **details)
        json_file(out/'controls.json', records)
        require(actual == expected, f'{label}: {actual} != {expected}')
    def rejects(label, fn):
        observed = rejected(fn)
        record(label, observed.split(':')[0], 'REJECTED', reason=observed)
    def mutant(label, function, old, new, probe, expected_normal, expected_mutated):
        source = inspect.getsource(function)
        require(source.count(old) == 1, 'mutation anchor drift: '+label)
        edited = source.replace(old, new)
        scope = dict(function.__globals__)
        exec(compile(edited, '<isolated mutation '+label+'>', 'exec'), scope)
        normal, changed = probe(function), probe(scope[function.__name__])
        mutants[label] = dict(function=function.__module__+'.'+function.__name__, old=old, new=new,
                              original_sha256=engine.digest(source.encode()), mutant_sha256=engine.digest(edited.encode()),
                              observed_normal=normal, observed_mutant=changed)
        json_file(out/'mutants.json', mutants)
        require(normal == expected_normal and changed == expected_mutated and normal != changed,
                f'mutant escaped or failed for wrong reason: {label}: {normal}, {changed}')
    tiny = aag(1, [], [2])
    lhs, rhs = out/'reference.aag', out/'other.aag'
    lhs.write_bytes(tiny)
    def verify(candidate, **kwargs):
        rhs.write_bytes(candidate)
        return engine.verify(lhs, rhs, evidence=out, native=native, **kwargs)
    for label, data, expected in [
        ('missing-input', aag(0, [], [0]), 'INTERFACE_MISMATCH'), ('extra-input', aag(2, [], [2]), 'INTERFACE_MISMATCH'),
        ('extra-output', aag(1, [], [2, 3]), 'INTERFACE_MISMATCH'), ('invalid', tiny[:-1], 'INVALID_INPUT'),
        ('unsupported', b'aag 2 1 1 1 0\n', 'UNSUPPORTED'), ('zero-output', aag(1, [], []), 'UNSUPPORTED'),
        ('symbols', tiny+b'i0 !odd [7]\no0 !odd [7]\n', 'UNSUPPORTED'), ('comments', tiny+b'c\nfoo\n','UNSUPPORTED')]:
        r = verify(data)
        record(label, r['status'], expected, request=r['request_id'])
    lhs.write_bytes(aag(1, [], [2, 3]))
    record('missing-output', verify(tiny)['status'], 'INTERFACE_MISMATCH')
    lhs.write_bytes(tiny)
    record('missing-artifact', engine.verify(lhs, out/'absent', evidence=out, native=native)['status'], 'INVALID_INPUT')
    record('temp-failure', engine.verify(lhs, rhs, evidence=lhs, native=native)['status'], 'ERROR')
    with patch.dict(os.environ, YOSYS='/usr/bin/false'):
        record('incorrect-tool', verify(tiny)['status'], 'ERROR')
    original_process = Run.process
    def wrong_version(self, label, *args, **kwargs):
        proc = original_process(self, label, *args, **kwargs)
        return {**proc, 'stdout': 'Yosys 0.70\n'} if label == 'version' else proc
    with patch.object(Run, 'process', wrong_version):
        record('bad-version', verify(tiny)['status'], 'ERROR', kind='injected version response')
    with ThreadPoolExecutor(2) as pool:
        # Same public files and same evidence parent, opposite results.
        rhs.write_bytes(aag(1, [], [3]))
        concurrent = list(pool.map(lambda path: engine.verify(lhs, path, evidence=out, native=native), (lhs, rhs)))
    record('concurrent', [r['status'] for r in concurrent], [E, N])
    require(len({r['evidence'] for r in concurrent}) == 2, 'shared request directory')
    stale = Path(concurrent[0]['evidence'])
    (stale/'model.json').write_text('deliberately stale')
    r = engine.verify(lhs, lhs, evidence=stale, native=native)
    record('stale-directory', r['status'], E, new_directory=r['evidence'])

    def alter_source(self, label, *args, **kwargs):
        proc = original_process(self, label, *args, **kwargs)
        if label == 'yosys':
            rhs.write_bytes(aag(1, [], [3]))
        return proc
    with patch.object(Run, 'process', alter_source):
        changing = verify(tiny)
        record('in-flight-change', changing['status'], 'ERROR', reason=changing['reason'])
        require('identity changed' in changing['reason'], 'mutation failed for the wrong reason')
    record('changed-artifact-rerun', engine.verify(lhs,rhs,evidence=out,native=native)['status'],N)

    run = Run(out)
    for label, cmd, state in [
        ('non-executable', [str(lhs)], 'ERROR'), ('missing-executable', [str(out/'absent')], 'ERROR'),
        ('process-exit', [sys.executable,'-c','raise SystemExit(7)'], 'EXITED'),
        ('crash', [sys.executable,'-c','import os,signal; os.kill(os.getpid(),signal.SIGTERM)'], 'EXITED'),
        ('output-limit', [sys.executable,'-c',f'import sys; sys.stdout.write("a"*{STREAM_LIMIT+17})'], 'ERROR'),
        ('invalid-text', [sys.executable,'-c','import sys; sys.stdout.buffer.write(bytes([255]))'], 'ERROR')]:
        proc = run.process(label, cmd, 4)
        require(proc['state'] == state and (state != 'EXITED' or proc['exit'] != 0), label+' wrong process outcome')
        record(label, yosys.classify(proc, False, 'unused', 0), 'ERROR', state=state, exit=proc['exit'])
    child = "import time,pathlib; time.sleep(1.2); pathlib.Path('survived').touch()"
    parent = 'import subprocess,sys,time; subprocess.Popen([sys.executable,"-c",'+repr(child)+']); print("ready",flush=True); time.sleep(5)'
    timed = run.process('watchdog', [sys.executable,'-c',parent], 0.5)
    require(timed['stdout'] == 'ready\n' and timed['exit'] < 0, 'watchdog failed to exercise running process')
    record('watchdog', yosys.classify(timed, False, '', 0), 'TIMEOUT')
    time.sleep(1.25)
    record('child-reaped', (out/'survived').exists(), False, test='killed child never produced delayed file')

    pos, = (semantic/'b1-baseline').glob('verify-*')
    neg, = (semantic/'stage0-fault').glob('verify-*')
    pr = load_json(pos/'yosys.process.json')
    marker = 'STAGE3_COMPLETE_' + load_json(pos/'result.json')['request_id']
    def injected(text):
        return {**pr, 'stdout': pr['stdout'].replace(yosys.UNSAT, text)}
    for label, proc, model, expected in [
        ('empty-log', {**pr,'stdout':''}, False,'ERROR'), ('missing-terminal', injected(''), False,'ERROR'),
        ('truncated', {**pr,'stdout':pr['stdout'][:-6]},False,'ERROR'),
        ('conflicting-first', injected('SAT solving timed out.\n'+yosys.UNSAT),False,'ERROR'),
        ('conflicting-last', injected(yosys.UNSAT+'\nSAT solving timed out.'),False,'ERROR'),
        ('actual-timeout-conflict', injected(yosys.TIMED_OUT+'\n'+yosys.UNSAT),False,'ERROR'),
        ('malformed-companion', injected(yosys.UNSAT+'\nSAT solving returned malformed data'),False,'ERROR'),
        ('double-solve', {**pr,'stdout':pr['stdout']+pr['stdout']},False,'ERROR'),
        ('unknown',injected(yosys.UNKNOWN),False,'UNKNOWN'), ('timeout-spelling',injected('SAT solving timed out.'),False,'TIMEOUT'),
        ('real-timeout-spelling',injected(yosys.TIMED_OUT),False,'TIMEOUT'),
        ('failed-exit',{**pr,'exit':1},False,'ERROR'),('stale-model',pr,True,'ERROR'),
        ('constrained-input',injected("Import set-constraint: extra_input = 0\n"+yosys.UNSAT),False,'ERROR'),
        ('missing-model',injected(yosys.SAT),False,'ERROR')]:
        record(label,yosys.classify(proc,model,marker,4),expected,kind='synthetic classifier input',
               stdout_sha256=engine.digest(proc['stdout'].encode()))
    model = load_json(neg/'model.json')
    model_path = out/'injected-model.json'
    for label in ('wrong-length','nonboolean','duplicate-model','inconsistent-model'):
        altered = deepcopy(model)
        s = altered['signal']
        if label == 'wrong-length': s.pop()
        if label == 'nonboolean': s[-1]['wave']='x4'
        if label == 'duplicate-model': s.append(s[-1])
        if label == 'inconsistent-model': s[-1]['wave']='04'
        json_file(model_path, altered)
        rejects(label, lambda: yosys.witness(model_path,3,load_json(neg/'yosys.process.json')['stdout']))
    def bad_replay(fn):
        for name in engine.ARTIFACTS:
            (out/name).write_bytes(tiny)
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            d=Path(tmp)
            for name in engine.ARTIFACTS: shutil.copyfile(out/name,d/name)
            return rejected(lambda: fn(Run(d),native,'0',1,1)).split(':')[0]
    record('replay-failure',bad_replay(engine.replay),'REJECTED')

    net = out/'altered-net'
    net.mkdir()
    shutil.copyfile(pos/'import.json',net/'import.json')
    for label in ('wrong-input-map','wrong-output-map','missing-comparison'):
        design=load_json(pos/'miter.json')
        cells=design['modules']['comparison']['cells']
        pins=cells['gate']['connections']
        if label == 'wrong-input-map': pins['p0'],pins['p1']=pins['p1'],pins['p0']
        if label == 'wrong-output-map': pins['q0'],pins['q6']=pins['q6'],pins['q0']
        if label == 'missing-comparison':
            reduce=next(c for c in cells.values() if c['type']=='$reduce_and')
            reduce['connections']['A'].pop()
            reduce['parameters']['A_WIDTH']=format(6,'032b')
        json_file(net/'miter.json',design)
        rejects(label, lambda: yosys.audit(net,4,7,pr['stdout']))

    base=load_json(pos/'result.json')
    pair=Pair((pos/'original.aag').read_bytes(),(pos/'candidate.aag').read_bytes(),E)
    def stale_probe(fn):
        return rejected(lambda: fn(base,pos,pair,'0'*32)).split(':')[0]
    record('stale-request',stale_probe(suite.audit_primary),'REJECTED')
    operands=deepcopy(base['operands'])
    operands['candidate.aag']['sha256']='0'*64
    rejects('bad-digest',lambda: engine.assert_binding(pos,operands))
    operands=deepcopy(base['operands'])
    operands['candidate.aag']['path']=str(lhs)
    def bad_binding(fn):
        return rejected(lambda: fn(pos,operands)).split(':')[0]
    record('changed-source',bad_binding(engine.assert_binding),'REJECTED')
    def no_case(fn):
        return rejected(lambda: fn({}, {'expected':E})).split(':')[0]
    record('missing-obligation',no_case(suite.coverage),'REJECTED')

    # Compile isolated function copies. Each probe must first pass with the production function.
    mutant('watchdog-as-equivalent',yosys.classify,"return 'TIMEOUT'","return 'EQUIVALENT'",
           lambda f:f(timed,False,marker,4),'TIMEOUT',E)
    mutant('ignore-process-failure',yosys.classify," or proc['exit'] != 0",'',
           lambda f:f({**pr,'exit':7},False,marker,4),'ERROR',E)
    mutant('prefer-unsat',yosys.classify,"    settings =","    if UNSAT in lines: return 'EQUIVALENT'\n    settings =",
           lambda f:f(injected(yosys.UNSAT+'\n'+yosys.TIMED_OUT),False,marker,4),'ERROR',E)
    mutant('ignore-trigger-coverage',yosys.audit," and sorted(reduce['A']) == sorted(comparator_bits)",'',
           lambda f:rejected(lambda:f(net,4,7,pr['stdout'])).split(':')[0],'REJECTED','ACCEPTED')
    mutant('ignore-replay',engine.replay,'require(bool(differences)', 'require(True',bad_replay,'REJECTED','ACCEPTED')
    mutant('ignore-source-digest',engine.assert_binding," and digest(read_operand(record['path'])) == expected",'',
           bad_binding,'REJECTED','ACCEPTED')
    mutant('ignore-missing-obligation',suite.coverage,'    require(set(results)', '    expected = {k:v for k,v in expected.items() if k in results}\n    require(set(results)',no_case,'REJECTED','ACCEPTED')
    # A stale whole-package substitution must fail even if its internal hashes are self-consistent.
    def stale_only(fn):
        try: fn(base,pos,pair,'0'*32)
        except ValueError as exc: return str(exc)
        return 'accepted'
    mutant('stale-request-id',suite.audit_primary,"    require(result['request_id']","    challenge = result['request_id']\n    require(result['request_id']",
           stale_only,'stale request identity','accepted')

    z3=engine.resolve_tool('Z3',('z3',))
    def encoding_probe(fn, inputs):
        query, _, _=fn(*inputs)
        query_file=out/'mutant-query.smt2'
        query_file.write_text(query)
        proc=run.process('mutant-z3-'+engine.digest(query.encode())[:16], [z3,'-T:5','-smt2',query_file],8)
        run.clean(proc)
        return proc['stdout'].strip()
    for label,old,new,inputs in [
        ('z3-and-of-differences',"'(assert (or '","'(assert (and '",(pair.gold, change_output(pair.gold,0))),
        ('z3-erase-phase','if literal % 2 else','if False else',(tiny,aag(1, [], [3]))),
        ('z3-wrong-constant',"{0: 'false'}","{0: 'true'}",(aag(1, [], [0]),aag(1, [(2,3)], [4])))]:
        normal,changed=('unsat','sat') if label=='z3-wrong-constant' else ('sat','unsat')
        mutant(label,oracles.z3_query,old,new,lambda f:encoding_probe(f,inputs),normal,changed)

    # Execute altered Yosys commands against a positive pair. The actual run must be rejected.
    def script_probe(function):
        with patch.object(yosys,'script',function):
            return engine.verify(pos/'original.aag',pos/'original.aag',native=native,evidence=out)['status']
    mutant('constrained-query',yosys.script,'-set trigger 1','-set trigger 1 -set in_p0 0',script_probe,E,'ERROR')
    mutant('swapped-positional-inputs',yosys.script,"for raw, alias in names(i, o).items()",
           "for raw, alias in ((r, {'p0':'p1','p1':'p0'}.get(n,n)) for r,n in names(i,o).items())",
           script_probe,E,'ERROR')
    require(set(records)==REQUIRED and set(mutants)==MUTANTS,'control/mutation inventory incomplete')
    return records,mutants

