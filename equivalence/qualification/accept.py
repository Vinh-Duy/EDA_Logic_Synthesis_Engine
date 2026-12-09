"""Fresh Stage 3 acceptance. Run from the repository root with python3 -B -m equivalence.qualification.accept."""
import argparse
import json
from pathlib import Path
import resource
import sys
import tarfile
import tempfile
import time

from verification.common import ROOT, json_file, load_json, require, sha, verify_manifest
from equivalence import verify as engine, yosys
from equivalence.process import Run, execute
from . import controls, deadline, oracles, suite

PACKAGE = ROOT/'docs/stage3'
GATES = ('integrity-before','predecessor','native-build','semantics','adverse-and-mutants','limits','integrity-after')
PREDECESSOR = 'a68c06c5ab9d31355b9b038d18183d3bbfe8098e7e5b5bf618cd1a1857e65777'


def inventory():
    manifest = ROOT/'docs/stage2/SHA256SUMS'
    require(sha(manifest) == PREDECESSOR, 'Stage 2 manifest changed')
    entries = verify_manifest(manifest, manifest.parent, 142)
    require(set(entries) | {manifest} == {p for p in manifest.parent.rglob('*') if p.is_file()}, 'Stage 2 package coverage')
    sources = {str(p.relative_to(ROOT)): sha(p) for p in sorted((ROOT/'equivalence').rglob('*'))
            if p.is_file() and '__pycache__' not in p.parts}
    pinned=verify_manifest(PACKAGE/'verification-inputs.sha256',ROOT)
    require(set(sources)=={str(p.relative_to(ROOT)) for p in pinned},'Stage 3 source inventory mismatch')
    return sources


def review_terminals(stage2, stage1_file, stage0):
    """Retroactive audit of genuine semantic transcripts, excluding injected classifier controls."""
    checked = {}
    def check(name, p, terminal):
        lines = p['stdout'].splitlines()
        observed = [l for l in lines if l.strip().lower().startswith(('sat solving','interrupted sat solver','sat proof'))]
        require(p['exit'] == 0 and not p['stderr'] and observed == [terminal], 'historical terminal conflict: '+name)
        checked[name] = terminal
    def oracle(results, read, prefix):
        for name, row in results.items():
            if row['actual'] in (suite.E, suite.N):
                check(prefix+name,read(name), yosys.SAT if row['actual']==suite.N else yosys.UNSAT)
    oracle(load_json(stage2/'oracle/results.json'),lambda n: load_json(stage2/'oracle'/n/'process.json'),'stage2/')
    oracle(json.loads(stage1_file('oracle/results.json')),lambda n:json.loads(stage1_file('oracle/'+n+'/process.json')),'stage1/')
    for filename, expectations in [('stage0-rerun.jsonl', {'yosys-equivalent':yosys.UNSAT,'yosys-fault':yosys.SAT,
            'yosys-cross-format':yosys.UNSAT}), ('stage0-port-rerun.jsonl', dict.fromkeys(('swap-inputs','swap-outputs'),yosys.SAT))]:
        rows = [json.loads(line) for line in stage1_file(filename).splitlines()]
        for name, term in expectations.items():
            row, = [r for r in rows if r.get('label')==name and 'stdout' in r]
            check('nested-stage0/'+name,row,term)
    for name in ('aliases','constants'):
        check('nested-stage0/'+name,json.loads(stage1_file('stage0-'+name+'.json')),yosys.UNSAT)
    if stage0:
        for name, filename, labels in [
            ('original-qualification','qualification-01.jsonl',{'yosys-equivalent':yosys.UNSAT,'yosys-fault':yosys.SAT,'yosys-cross-format':yosys.UNSAT}),
            ('original-ports','port-mutations.jsonl',{'swap-inputs':yosys.SAT,'swap-outputs':yosys.SAT})]:
            rows=[json.loads(line) for line in (stage0/filename).read_text().splitlines()]
            for label,term in labels.items():
                row,=[r for r in rows if r.get('label')==label and 'stdout' in r]
                check(name+'/'+label,row,term)
    return checked


def acceptance(out):
    run = Run(out)
    state = dict.fromkeys(GATES,'NOT_RUN')
    start = time.monotonic()
    def gate(name, fn):
        require(state[name]=='NOT_RUN','duplicate gate')
        json_file(out/'gates.json',state)
        print(name,flush=True)
        try: value = fn()
        except Exception as exc:
            state[name]='FAIL'
            json_file(out/'gates.json',state)
            json_file(out/'failure.json',dict(gate=name,reason=str(exc)))
            raise
        state[name]='PASS'
        json_file(out/'gates.json',state)
        return value
    def checked(label, argv, timeout):
        proc=run.process(label, argv, timeout)
        run.clean(proc)
        return proc
    def before():
        sources=inventory()
        checked('old-package-audit',[sys.executable,'-B',ROOT/'verification/stage2/accept.py','--audit-package'],90)
        json_file(out/'sources.json',sources)
        historical=review_terminals(ROOT/'docs/stage2/evidence/run',
                lambda s:(ROOT/'docs/stage1/evidence/run'/s).read_bytes(),ROOT/'docs/stage0/evidence/private-host')
        json_file(out/'historical-terminal-audit.json',historical)
        return sources
    sources=gate('integrity-before',before)
    def prior():
        dest=out/'predecessor'
        checked('predecessor',[sys.executable,'-B',ROOT/'verification/stage2/accept.py','--build',dest],900)
        fresh,=dest.glob('stage2-accept-*')
        old_plan=load_json(ROOT/'verification/stage2/plan.json')
        require(load_json(fresh/'gates.json')==dict.fromkeys(old_plan['gates'],'PASS'),'incomplete predecessor run')
        verify_manifest(fresh/'SHA256SUMS',fresh,116)
        with tarfile.open(fresh/'predecessor.tar.gz') as archive:
            audited=review_terminals(fresh,lambda s:archive.extractfile(s).read(),None)
        json_file(out/'fresh-terminal-audit.json',audited)
        proc=execute([sys.executable,'-B',ROOT/'docs/stage2/evidence/probe-package-controls.py',
                      fresh,out/'old-rejections.json'],ROOT,90)
        json_file(out/'old-rejection-controls.process.json',proc)
        Run.clean(proc)
        require(len(load_json(out/'old-rejections.json'))==6,'missing predecessor rejection')
        return fresh
    fresh=gate('predecessor',prior)
    with tempfile.TemporaryDirectory(prefix='stage3-native-') as tmp:
        native=Path(tmp).resolve()/'aigtool'
        gate('native-build',lambda:checked('build',['make','-C',ROOT,f'BUILD={native.parent}','build'],90))
        folder=out/'semantic'
        folder.mkdir()
        cases=gate('semantics',lambda:suite.semantic(folder,fresh/'oracle/emitted',native))
        faults,mutants=gate('adverse-and-mutants',lambda:controls.controls(out/'adverse',folder,native))
        def limits():
            folder=out/'limits'
            folder.mkdir()
            result=deadline.probe(folder,native)
            proc=load_json(Path(result['evidence'])/'yosys.process.json')
            require(result['status'] in ('TIMEOUT',suite.E) and
                    (result['status'] != 'TIMEOUT' or proc['state']=='TIMEOUT' or yosys.TIMED_OUT in proc['stdout']),
                    'unexpected deadline control outcome')
            # On a fast host the unsatisfiable control may finish. The real host watchdog is mandatory separately.
            query,_,_=oracles.z3_query((folder/'pigeonhole.aag').read_bytes(),(folder/'false.aag').read_bytes())
            (folder/'deadline.smt2').write_text(query+'(get-info :reason-unknown)\n')
            proc_z=Run(folder).process('z3-inner-timeout',[engine.resolve_tool('Z3',('z3',)),'-t:1','-smt2','deadline.smt2'],10)
            Run.clean(proc_z)
            require(proc_z['stdout'].splitlines()==['unknown','(:reason-unknown "timeout")'],
                    'Z3 inner timeout control inconclusive')
            return dict(yosys=result['status'],yosys_process=proc['state'],seconds=proc['elapsed_s'],
                        z3=proc_z['stdout'].splitlines(),child_peak_rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                        child_peak_rss_unit='bytes on macOS',scope='largest child so far, includes predecessor and compiler')
        limit=gate('limits',limits)
    def after():
        require(inventory()==sources,'Stage 3 verification sources changed in flight')
        checked('old-package-final',[sys.executable,'-B',ROOT/'verification/stage2/accept.py','--audit-package'],90)
        verify_manifest(fresh/'SHA256SUMS',fresh,116)
    gate('integrity-after',after)
    require(state==dict.fromkeys(GATES,'PASS'),'mandatory gate skipped')
    summary=dict(gates=state,cases=len(cases),equivalent=sum(r['status']==suite.E for r in cases.values()),
                 comparisons=sum(r['outputs'] for r in cases.values()),exhaustive_rows=sum(r['exhaustive'].get('rows',0) for r in cases.values()),
                 exhaustive_cases=sum(r['exhaustive']['status']!='SKIPPED' for r in cases.values()),z3_cases=len(cases),
                 adverse=len(faults),mutants=len(mutants),limits=limit,elapsed_s=round(time.monotonic()-start,3))
    json_file(out/'summary.json',summary)
    paths=sorted(p for p in out.rglob('*') if p.is_file())
    (out/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.relative_to(out)}\n' for p in paths))
    verify_manifest(out/'SHA256SUMS',out,len(paths))
    print(json.dumps(summary),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=ROOT/'build')
    args=parser.parse_args()
    args.evidence.mkdir(exist_ok=True,parents=True)
    out=Path(tempfile.mkdtemp(prefix='stage3-accept-',dir=args.evidence)).resolve()
    print(out,flush=True)
    acceptance(out)


if __name__=='__main__':
    main()
