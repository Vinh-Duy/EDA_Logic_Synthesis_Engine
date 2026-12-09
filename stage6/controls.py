"""Executable mutations in private copies and fail-closed publication challenges."""
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from equivalence.qualification.oracles import exhaustive
from stage4.tests.graphs import stats
from stage4.tests.integration import audit, stale_request, tamper_candidate
from stage5 import graph
from stage5.accept_a import changed
from stage5.qualify import directory, verify_pair
from verification.common import ROOT, json_file, load_json, require
from equivalence.process import Run
from . import scheduler, optimize as app
from .checks import audit_search
from .qualification import secondary
from .scheduler import Limits


def controls(out, cases, build):
    records = {}
    def baseline(name):
        r = load_json(cases/name/'native/receipt.json')
        return Path(r['evidence'])/'b2.aag'

    def mutant(label, old, new, name, expected, limits=Limits()):
        scope = changed(scheduler,old,new,out,label)
        folder = directory(out/label)
        source = baseline(name)
        try:
            rep = scope['Search'](source,build/'aig-trial',folder,limits).finish(folder/'out.aag')
            json_file(folder/'report.json',rep)
            audit_search(folder,source,folder/'out.aag',rep)
        except ValueError as exc:
            require(expected in str(exc),'unexpected mutation detector '+label+': '+str(exc))
            records[label] = str(exc)
        else:
            raise ValueError('survived '+label)

    mutant('reset-between-passes',"return cap - self.totals[name] - local[name]",
           "return cap - local[name]",'balance-exposes-rewrite','shared budget overrun',Limits(evaluations=3))
    mutant('free-rejections',"local['rejected'] += 1","local['work'] -= charge\n        local['rejected'] += 1",
           'factor','per-pass ledger')
    mutant('omit-no-progress',"if not round_counts['accepted']:","if False:",'constants','continued no-progress')
    # Keep the original graph as the later incumbent's metric reference.
    mutant('stale-metrics','g = self.graph\n','g = getattr(self, "first_graph", self.graph)\n'
           '            self.first_graph = g\n','factor','whole-graph trial metrics disagree')
    mutant('stale-cuts','plans = proposals(kind, self.graph, local,',
           'if not hasattr(self, "first_graph"):\n            self.first_graph = self.graph\n'
           '        plans = proposals(kind, self.first_graph, local,','balance-exposes-rewrite','process startup, exit')
    mutant('reverse-ties','for program in libraries[width][table]:','for program in reversed(libraries[width][table]):',
           'factor','candidate enumeration')
    mutant('wrong-order',"ORDER = ('balance', 'rewrite')","ORDER = ('rewrite', 'balance')",'factor','pass order')
    mutant('discard-partial','data = read_operand(self.path)','data = read_operand(self.run.work/"trial-000.aag")',
           'balance-exposes-rewrite','incumbent identity changed',Limits(evaluations=3))
    mutant('size-off-by-one','self.graph.units > self.limits.graph_units','self.graph.units >= self.limits.graph_units',
           'interface-512','size classification')
    mutant('false-completion',"return 'BUDGET_LIMITED', str(exc)","return 'CONVERGED', str(exc)",
           'chain4','limited classification',Limits(evaluations=0))
    mutant('unreported-visit','passes=len(self.passes)','passes=max(0,len(self.passes)-1)',
           'chain4','scheduler overhead')

    shared = load_json(cases/'shared-products/native/receipt.json')
    work = Path(shared['evidence'])
    rows = load_json(work/'decisions.json')
    old = stats((work/'b2.aag').read_bytes())
    for label,predicate,delta in [('neutral','new_count <= old_count',0),('area-growth','True',1)]:
        row = next(r for r in rows if r['decision']=='no_area_gain' and r['cost']['reachable_ands']==old['reachable_ands']+delta)
        args = ('b4',old['reachable_ands'],old['output_depths'],row['cost']['reachable_ands'],row['cost']['output_depths'])
        altered = changed(graph,'if new_count < old_count else','if '+predicate+' else',out,label)['policy']
        require(graph.policy(*args)!='accept' and altered(*args)=='accept','cost mutant survived')
        records[label] = row
    mixed = cases/'mixed-depth/original.aag'
    after = out/'mixed-depth-after.aag'
    after.write_bytes(mixed.read_bytes().replace(b'\n14\n18\n18\n',b'\n18\n14\n14\n'))
    proof = verify_pair(out/'mixed-cost-proof',mixed,after,build)
    old,new = [stats(f.read_bytes()) for f in (mixed,after)]
    args = ('b3',old['reachable_ands'],old['output_depths'],new['reachable_ands'],new['output_depths'])
    altered = changed(graph,'any(new > old for old, new in zip(old_depths, new_depths))',
                      'max(new_depths) > max(old_depths)',out,'max-only')['policy']
    require(graph.policy(*args)=='output_depth_regression' and altered(*args)=='accept', 'depth mutant survived')
    records['max-only'] = dict(before=old,after=new,verification=proof)

    source = cases/'factor/original.aag'
    real = app.engine.verify
    def absent(*args,**kw):
        proof = real(*args,**kw)
        (Path(proof['evidence'])/'miter.json').unlink()
        return proof

    def publication_control(label, hook, fn=app.optimize, published=False):
        folder = directory(out/label)
        with patch.object(app.engine,'verify',hook):
            r = fn(source,folder/'output.aag',evidence=folder,build=build)
        require((r['status']=='PUBLISHED')==published and (folder/'output.aag').exists()==published
                and (r['publication'] is not None)==published,'publication guard '+label)
        json_file(folder/'receipt.json',r)
        return r

    negatives = {}
    for status in sorted(('NON_EQUIVALENT','INTERFACE_MISMATCH','INVALID_INPUT','UNSUPPORTED','UNKNOWN','TIMEOUT',
                          'ERROR','SKIPPED','NOT_RUN')):
        def unavailable(*args, **kwargs):
            return dict(status=status,reason='injected disposition',evidence=None)
        r = publication_control('inject-'+status,unavailable)
        require(r['failure_status']==status and r['failure_phase']=='VERIFICATION','status bypass')
        negatives[status] = r['status']
    for name,hook in [('stale-request',stale_request),('changed-bytes',tamper_candidate),('missing-proof',absent)]:
        r = publication_control(name,hook)
        require(r['verification_status']=='EQUIVALENT','control failed to reach genuine verifier')
        negatives[name] = r['reason']
    altered = changed(app,'and engine.read_operand(candidate) == data','and True',out,'omit-last-read')['optimize']
    records['omit-last-read'] = publication_control('tamper-mutant',tamper_candidate,altered,True)['status']
    altered = changed(app,"all(sha(proof_dir/name) == proof['files'][name] for name in PROOF_FILES)",
                      'True',out,'omit-proof-hashes')['optimize']
    records['omit-proof-hashes'] = publication_control('missing-proof-mutant',absent,altered,True)['status']

    # Compiled semantic mutation in the actual evaluator, run via the normal B5 release path.
    cpp = (ROOT/'stage5/trial.cpp').read_text()
    token = 'arena.graph.outputs.push_back(lookup(mapping, lit));'
    require(cpp.count(token)==1,'ambiguous semantic mutant')
    mutant_source = out/'remap.cpp'
    mutant_source.write_text(cpp.replace(token,'arena.graph.outputs.push_back(lookup(mapping, lit & ~1u));'))
    tools = directory(out/'mutant-bin')
    for name in ('aigtool','aig-candidate'):
        (tools/name).symlink_to(build/name)
    Run.clean(Run(out).process('compile-remap',['c++','-std=c++17','-I'+str(ROOT/'src'),'-I'+str(ROOT/'stage4'),
        mutant_source,ROOT/'stage4/optimizer.cpp',ROOT/'src/hashed_aig.cpp',ROOT/'src/raw_circuit.cpp',
        '-o',tools/'aig-trial'],90))
    folder = directory(out/'semantic')
    r = app.optimize(source,folder/'forbidden.aag',evidence=folder,build=tools)
    json_file(folder/'receipt.json',r)
    require(r['status']=='REJECTED' and r['publication'] is None and not (folder/'forbidden.aag').exists()
            and r['verification_status']=='NON_EQUIVALENT', 'semantic mutant survived')
    replay = audit(r,'NON_EQUIVALENT')
    bad = Path(r['verification_evidence'])/'candidate.aag'
    replay['truth'] = exhaustive(source.read_bytes(),bad.read_bytes())
    replay['z3'] = secondary(folder/'z3',source,bad,build)
    require(replay['truth']['status']==replay['z3']['status']=='NON_EQUIVALENT', 'semantic oracle disagreement')
    records['output-phase'] = replay

    for field in vars(Limits()):
        for invalid in (-1, True, 1 << 128):
            bad_limits = replace(Limits(),**{field:invalid})
            r = app.optimize(source,out/'invalid.aag',build=build,evidence=out,limits=bad_limits)
            require(r['failure_phase']=='ADMISSION' and not (out/'invalid.aag').exists(),'invalid budget accepted')
    # Genuine construction failure must never reuse a previous successful run.
    broken = directory(out/'broken-tools')
    for name in ('aigtool','aig-candidate'):
        (broken/name).symlink_to(build/name)
    (broken/'aig-trial').symlink_to('/usr/bin/false')
    failed = app.optimize(source,out/'forbidden.aag',evidence=out,build=broken)
    require(failed['failure_phase']=='OPTIMIZATION' and failed['verification_status']=='NOT_RUN'
            and not (out/'forbidden.aag').exists(),'failed search published')
    json_file(out/'construction-failure.json',failed)
    json_file(out/'mutations.json',records)
    json_file(out/'negative-controls.json',negatives)
    return records,negatives
