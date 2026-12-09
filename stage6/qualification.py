"""Stage 6 release, ledger, cross-build and arm-isolation checks."""
from dataclasses import asdict
import json
from pathlib import Path
import sys

from equivalence import verify as engine
from equivalence.qualification.oracles import exhaustive, z3_check
from stage4.tests.graphs import stats
from stage4.tests.integration import audit
from stage5.qualify import ROOT, Run, directory, verify_pair
from verification.common import json_file, load_json, require, resolve_tool, sha
from .checks import audit_search
from .fixtures import small, sizes
from .scheduler import Limits


def invoke(folder, module, args, seconds=80, env=None):
    proc = Run(folder).process('cli', [sys.executable,'-B','-m',module,*args], seconds,
                               {'PYTHONPATH':str(ROOT), **(env or {})})
    Run.clean(proc)
    return json.loads(proc['stdout']), proc['elapsed_s']


def secondary(folder, original, candidate, build):
    folder = directory(folder)
    tool = Path(resolve_tool('Z3', ('z3',)))
    require(sha(tool) == load_json(engine.TOOL_RECORD)['z3']['sha256'], 'unqualified Z3')
    for name, source in zip(engine.ARTIFACTS, (original, candidate)):
        (folder/name).write_bytes(source.read_bytes())
    return z3_check(Run(folder), tool, build/'aigtool')


def publish(folder, arm, source, build, limits=Limits(), z3=False):
    directory(folder)
    output = folder/'verified.aag'
    args = [arm,source,output,'--build',build,'--evidence',folder]
    if arm == 'b5':
        for key, value in asdict(limits).items():
            args.extend(['--'+key.replace('_','-'), str(value)])
        module = 'stage6.optimize'
    else:
        args.extend(['--evaluations',str(limits.evaluations)])
        module = 'stage5.optimize'
    receipt, seconds = invoke(folder, module, args)
    json_file(folder/'receipt.json',receipt)
    verified = audit(receipt,'EQUIVALENT',output)
    require(sha(source)==verified['original_sha256'], 'wrong original verified')
    work = Path(receipt['evidence'])
    rep = receipt['search']
    if arm == 'b5':
        sequence = audit_search(work, work/'b2.aag', output, rep)
        require(receipt['strategy']==rep['strategy']=='alternating-v1' and receipt['config']['search']==asdict(limits)
                and receipt['b2_sha256']==sha(work/'b2.aag'), 'B5 configuration identity')
        expected = ('VERIFIED_UNCHANGED' if not sequence else 'VERIFIED_IMPROVED' if rep['termination']=='CONVERGED'
                    else 'VERIFIED_PARTIALLY_OPTIMIZED')
        require(receipt['disposition']==expected,'release disposition')
        usage = dict(passes=len(rep['passes']), evaluations=rep['used']['evaluations'], work=rep['used']['work'],
                     accepted=len(sequence), sequence=sequence, termination=rep['termination'], reason=rep['reason'])
    else:
        usage = dict(passes=1, sweeps=rep['sweeps'],evaluations=rep['evaluations'],work=rep['work'],
                     accepted=rep['accepted'],termination=rep['optimization_status'],reason=rep['stop'])
    if stats(source.read_bytes())['inputs'] <= 12:
        verified['truth'] = exhaustive(source.read_bytes(),output.read_bytes())
        require(verified['truth']['status']=='EQUIVALENT','final truth mismatch')
    if z3:
        verified['z3'] = secondary(folder/'z3',source,output,build)
        require(verified['z3']['status']=='EQUIVALENT','secondary disagreement')
    return dict(**stats(output.read_bytes()),sha256=sha(output),b2_sha256=sha(work/'b2.aag'),verification=verified,
                **usage,search_seconds=load_json(work/'search.process.json')['elapsed_s'],
                b2_seconds=load_json(work/'b2.process.json')['elapsed_s'],cli_seconds=seconds)


def test_cases():
    fixtures = {name:(data,Limits()) for name,data in {**small(),**sizes()}.items()}
    raw = small()
    for key, name, limits in (
        ('zero','chain4',Limits(evaluations=0)), ('between','chain4',Limits(evaluations=1)),
        ('during','balance-exposes-rewrite',Limits(evaluations=3)), ('no-round','factor',Limits(rounds=0)),
        ('one-round','rewrite-exposes-balance',Limits(rounds=1)), ('untried','chain4',Limits(work=1)),
        ('cut-admission','factor',Limits(cut_pairs=191)), ('smaller-size','factor',Limits(graph_units=6)),
        ('matched-forward','balance-exposes-rewrite',Limits(evaluations=2)),
        ('matched-reverse','rewrite-exposes-balance',Limits(evaluations=2))):
        fixtures[key] = (raw[name],limits)
    return fixtures


def suite(parent, build, san):
    rows = {}
    fixtures = test_cases()
    scalable = sizes()
    for name,(data,limits) in fixtures.items():
        folder = directory(parent/name)
        source = folder/'original.aag'
        source.write_bytes(data)
        row = publish(folder/'native','b5',source,build,limits,z3=name in
                      ('factor','balance-exposes-rewrite','rewrite-exposes-balance','interface-513','between','constants'))
        rows[name] = row
        # Reconstruct B2 independently with the sanitized binary, then audit every emitted trial.
        checks = directory(folder/'sanitizer')
        b2 = checks/'b2.aag'
        Run.clean(Run(checks).process('b2',[san/'aig-candidate',source,b2],15))
        require(sha(b2) == row['b2_sha256'], 'sanitized B2 identity')
        output = checks/'diagnostic.aag'
        report, _ = invoke(checks,'stage6.scheduler',[b2,output,san/'aig-trial',checks,json.dumps(asdict(limits))])
        audit_search(checks,b2,output,report)
        receipt = load_json(folder/'native/receipt.json')
        require(report==receipt['search'] and sha(output)==row['sha256'], 'cross-build determinism')
        json_file(checks/'report.json',report)
        if name in scalable:
            measure = directory(folder/'measure')
            measurement,_ = invoke(measure,'stage6.probe',[b2,build/'aig-trial',measure])
            require(load_json(measure/'report.json')==report and sha(measure/'diagnostic.aag')==sha(output),
                    'measurement changed trajectory')
            row['measurement'] = measurement['usage']
        if name in ('balance-exposes-rewrite','between'):
            verified = publish(folder/'san-publish','b5',source,san,limits)
            require(verified['sha256']==row['sha256'], 'sanitizer publication')
        if name in ('balance-exposes-rewrite','rewrite-exposes-balance','zero'):
            repeat = directory(folder/'repeat')
            rep, _ = invoke(repeat,'stage6.scheduler',[b2,repeat/'out.aag',build/'aig-trial',repeat,
                            json.dumps(asdict(limits))],env={'PYTHONHASHSEED':'1703'})
            require(rep==report and sha(repeat/'out.aag')==sha(output) and
                    (repeat/'decisions.json').read_bytes()==(checks/'decisions.json').read_bytes(), 'seeded determinism')
    require([x[:2] for x in rows['balance-exposes-rewrite']['sequence']]==[[1,'balance'],[1,'rewrite']]
            and [x[:2] for x in rows['rewrite-exposes-balance']['sequence']]==[[1,'rewrite'],[2,'balance']],
            'missing pass-order interaction')
    for name,(reason,accepted) in dict(zero=('evaluations',0),between=('evaluations',1),during=('evaluations',1),
            untried=('work',0),balanced=('no_progress_round',0),constants=('no_progress_round',0),
            **{'four-factors':('accepted',4),'cut-admission':('cut_pairs',0),'no-round':('rounds',0),'one-round':('rounds',1),
               'smaller-size':('graph_units',0),'interface-511':('no_progress_round',1),
               'interface-512':('no_progress_round',1),'interface-513':('graph_units',0),
               'shared-513':('graph_units',0),'wide-512':('work',0)}).items():
        require((rows[name]['reason'],rows[name]['accepted'])==(reason,accepted),'boundary outcome '+name)
    require(rows['reuse']['reachable_ands']==2 and rows['shared-products']['reachable_ands']==3 and
            rows['deep-512']['max_output_depth'] < 509,'global objectives')
    json_file(parent/'cases.json',rows)
    return rows


def arms(parent, cases_dir, rows, build):
    demos = {}
    for name in ('balance-exposes-rewrite','rewrite-exposes-balance','chain4','shared-products','dead',
                 'matched-forward','matched-reverse'):
        folder = directory(parent/name)
        source = cases_dir/name/'original.aag'
        b5 = load_json(cases_dir/name/'native/receipt.json')
        work = Path(b5['evidence'])
        b2 = work/'b2.aag'
        basic = b5['baseline']
        b1 = folder/'b1.aag'
        proc = Run(folder).process('b1',[build/'aigtool','hash',source,b1],15)
        Run.clean(proc)
        results = {}
        for arm,file,seconds in [('b0',source,0),('b1',b1,proc['elapsed_s']),('b2',b2,rows[name]['b2_seconds'])]:
            proof = verify_pair(folder/arm,source,file,build)
            measured = stats(file.read_bytes())
            require(measured == basic[arm], 'basic arm metrics')
            results[arm] = dict(**measured,sha256=sha(file),search_seconds=seconds,verification=proof,
                                passes=int(arm!='b0'), evaluations=0, accepted=0, termination='DIRECT')
        results['basic_accounting'] = basic
        limit = Limits(evaluations=2) if name.startswith('matched-') else Limits()
        for arm in ('b3','b4'):
            results[arm] = publish(folder/arm,arm,source,build,limit)
            require(results[arm]['b2_sha256']==sha(b2)==rows[name]['b2_sha256'], 'advanced arm starting identity')
        results['b5'] = rows[name]
        demos[name] = results
    require(demos['balance-exposes-rewrite']['b4']['accepted']==0 and
            demos['rewrite-exposes-balance']['b3']['accepted']==0 and
            demos['chain4']['b3']['sha256']==demos['chain4']['b5']['sha256'] and
            demos['shared-products']['b5']['sha256']==demos['shared-products']['b2']['sha256'], 'individual controls')
    require(all(demos[k][arm]['evaluations']<=2 for k in ('matched-forward','matched-reverse')
                for arm in ('b3','b4','b5')), 'matched allowances')
    json_file(parent/'demonstrations.json',demos)
    return demos
