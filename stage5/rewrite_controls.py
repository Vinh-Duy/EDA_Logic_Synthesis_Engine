"""Execute structural and policy mutants on exact Stage 5B fixtures."""
import json
from collections import Counter
from unittest.mock import patch

from . import balance, graph, optimize as app, rewrite, search
from .accept_a import changed
from .qualify import (ROOT, Graph, Run, directory, json_file, require, sha,
                      N, verify_pair, stats, E)
from .library import library
from stage4.tests.integration import audit


def controls(out, native, build):
    records={}
    def change(module,old,new,label):
        return changed(module,old,new,out,label)
    def semantic(label, module, old, new):
        fn=change(module,old,new,label)['proposals']
        folder=directory(out/label)
        with patch.object(rewrite,'proposals',fn):
            search.search('b4',native/'factor/b2.aag',folder/'diagnostic.aag',build/'aig-trial',folder,64)
        return verify_pair(folder/'sat',native/'factor/original.aag',folder/'diagnostic.aag',build,N)

    records['bit-order']=semantic('bit-order',rewrite,'if r & (1<<i)','if not r & (1<<i)')
    records['root-phase']=semantic('root-phase',rewrite,'Proposal(root,steps,result,','Proposal(root,steps,result ^ 1,')
    base=native/'factor/b2.aag'
    g=Graph(base.read_bytes())
    r=max(g.gates)
    leaves=(1,2,3)
    table=rewrite.truth(g,r,leaves)
    def must_reject(label, action, reason):
        try:
            action()
        except (ValueError, KeyError, RuntimeError) as exc:
            require(reason in str(exc),label+' failed at the wrong guard: '+str(exc))
            records[label]=dict(observed=str(exc))
            return
        raise ValueError('survived: '+label)
    bad=change(rewrite,'set(left).union(right)','set(left).intersection(right)','cut-intersection')
    must_reject('cut-intersection',lambda:bad['cut_sets'](g,Counter()),'unbound input')
    bad=change(rewrite,'cuts[a >> 1]','cuts[(a >> 1) - (a & 1)]','phase-as-id')
    must_reject('phase-as-id',lambda:bad['cut_sets'](g,Counter()),'unbound input')
    bad=change(rewrite,'elif node and node not in inside:', 'elif node in graph.gates and node not in inside:',
               'uncovered-pi')
    must_reject('production-uncovered-pi',lambda:rewrite.cone(g,r,(1,)), 'unbound input')
    inside,_=bad['cone'](g,r,(1,))
    require(r in inside,'incomplete-cut control did not reach root')
    records['uncovered-pi']=dict(incorrectly_admitted=[1])
    must_reject('trivial-root',lambda:rewrite.truth(g,r,(r,)), 'self reference')
    bad=change(rewrite,'[2*node for node in leaves]','[2*node for node in reversed(leaves)]','leaf-permutation')
    must_reject('leaf-permutation',lambda:bad['instantiate'](r,leaves,table,library(3)[table][0]),'truth mismatch')
    must_reject('wrong-function',lambda:rewrite.instantiate(r,leaves,table,library(3)[table^1][0]),'truth mismatch')
    from . import library as libmod
    bad=change(libmod,'forms.add(encode(decompose(table, order),width))',
               'forms.add(encode(decompose(table ^ 1, order),width))','bad-library')
    must_reject('bad-library',lambda:bad['library'](2),'invalid generated candidate')
    with patch.object(rewrite,'library',lambda width:{}):
        c=Counter()
        require(not list(rewrite.proposals(g,c)) and c['missing_candidates']>0,'missing function fallback')
        records['missing-function']=dict(c)

    folder=directory(out/'stale-cuts')
    old='for plan in generate(graph, counts):'
    new='if sweeps == 1:\n            cached_graph = graph\n        for plan in generate(cached_graph, counts):'
    bad=change(search,old,new,'stale-generation')
    must_reject('stale-generation',lambda:bad['search']('b4',base,folder/'out.aag',build/'aig-trial',folder,64),
                'process startup, exit')
    require(any('invalid trial header' in json.loads(f.read_text())['stderr']
                for f in folder.glob('*.process.json')), 'stale generation was not detected at graph boundary')
    # This plan reconstructs the root, then tries to use it in a new AND.
    folder=directory(out/'self-reference')
    probe=Graph(base.read_bytes())
    a,b=probe.gates[r]
    (folder/'trial.plan').write_text(f'{r} 2\n{a} {b}\n{2*r} 2\n{2*(r+1)}\n')
    run=Run(folder)
    proc=run.process('self',[build/'aig-trial',base,folder/'trial.plan',folder/'bad.aag'],5)
    run.clean(proc)
    require(json.loads(proc['stdout'])=={'invalid_dependency':True} and not (folder/'bad.aag').exists(),
            'self-dependent trial admitted')
    records['self-reference']='invalid_dependency'

    rows=json.loads((native/'shared-products/decisions.json').read_text())
    negative=next(t for t in rows if t.get('gain',0)<0 and t['decision']=='no_area_gain')
    neutral=next(t for t in rows if t.get('gain')==0 and t['decision']=='no_area_gain')
    old=stats((native/'shared-products/b2.aag').read_bytes())
    for label,expr,row in [('zero-gain','new_count <= old_count',neutral),('negative-gain','True',negative)]:
        fn=change(graph,'if new_count < old_count else',f'if {expr} else',label)['policy']
        args=('b4',old['reachable_ands'],old['output_depths'],row['cost']['reachable_ands'],row['cost']['output_depths'])
        require(fn(*args)=='accept' and graph.policy(*args)=='no_area_gain',label+' survived')
        records[label]=row
    verify_pair(out/'unfavorable-equivalence',native/'shared-products/b2.aag',
                native/'shared-products'/(negative['trial']+'.aag'),build)
    bad=change(search,"generate = balance.proposals if arm == 'b3' else rewrite.proposals",
               "generate = rewrite.proposals if arm == 'b3' else balance.proposals",'swapped-arms')
    for arm,case in [('b4','factor'),('b3','chain4')]:
        folder=directory(out/('swap-'+arm))
        rep=bad['search'](arm,native/case/'b2.aag',folder/'out.aag',build/'aig-trial',folder,64)
        trials=json.loads((folder/'decisions.json').read_text())
        require((arm=='b4' and rep['accepted']==0) or
                (arm=='b3' and any('table' in t['proposal'] for t in trials)),'arm swap survived')
        records['swap-'+arm]=rep

    file=out/'remap.cpp'
    src=(ROOT/'stage5/trial.cpp').read_text()
    old='arena.graph.outputs.push_back(lookup(mapping, lit));'
    require(src.count(old)==1,'remap mutant source')
    file.write_text(src.replace(old,'arena.graph.outputs.push_back(lookup(mapping, lit & ~1u));'))
    exe=out/'bad-remap'
    Run.clean(Run(out).process('compile-remap',['c++','-std=c++17','-I'+str(ROOT/'src'),'-I'+str(ROOT/'stage4'),
        file,ROOT/'stage4/optimizer.cpp',ROOT/'src/hashed_aig.cpp',ROOT/'src/raw_circuit.cpp','-o',exe],60))
    folder=directory(out/'remap')
    search.search('b4',base,folder/'out.aag',exe,folder,64)
    records['remap']=verify_pair(folder/'sat',native/'factor/original.aag',folder/'out.aag',build,N)
    broken=directory(out/'mutant-tools')
    (broken/'aigtool').symlink_to(build/'aigtool')
    (broken/'aig-candidate').symlink_to(build/'aig-candidate')
    (broken/'aig-trial').symlink_to(exe)
    for arm,case in [('b4','factor'),('b3','complement')]:
        folder=directory(out/('reject-remap-'+arm))
        receipt=app.optimize(arm,native/case/'original.aag',folder/'forbidden.aag',build=broken,evidence=folder)
        require(receipt['status']=='REJECTED' and receipt['verification_status']==N and
                receipt['publication'] is None and not (folder/'forbidden.aag').exists(), 'SAT publication control')
        records['reject-remap-'+arm]=audit(receipt,N)
        json_file(folder/'receipt.json',receipt)
    # Independently computed old/new structural sets detect a bad delta even
    # if the serialized graph and its semantics are unaffected.
    cost_src = out/'bad-cost.cpp'
    # Limit the change to the lost-node field in the native JSON formatter.
    token = '<< lost <<'
    require(src.count(token)==1, 'native cost mutation identity')
    cost_src.write_text(src.replace(token,'<< (lost+1) <<'))
    cost_exe = out/'bad-cost'
    Run.clean(Run(out).process('compile-cost',['c++','-std=c++17','-I'+str(ROOT/'src'),'-I'+str(ROOT/'stage4'),
        cost_src,ROOT/'stage4/optimizer.cpp',ROOT/'src/hashed_aig.cpp',ROOT/'src/raw_circuit.cpp','-o',cost_exe],60))
    folder=directory(out/'cost-accounting')
    must_reject('wrong-global-gain',lambda:search.search('b4',base,folder/'out.aag',cost_exe,folder,64),
                'whole-graph gain discrepancy')
    # Inject an inconclusive decision at the verifier boundary. A source change
    # that skips checked_result publishes under the same injection.
    wrong=change(app,"= checked_result(result, work, nonce,", "= {} if result['status']=='UNKNOWN' else checked_result(result, work, nonce,",
                 'verification-bypass')['optimize']
    for name,func,expected in [('normal-unknown',app.optimize,'REJECTED'),('bypass-mutant',wrong,'PUBLISHED')]:
        folder=directory(out/name)
        with patch.object(app.engine,'verify',return_value=dict(status='UNKNOWN',reason='injected',evidence=None)):
            receipt=func('b4',native/'factor/original.aag',folder/'control-only.aag',build=build,evidence=folder)
        require(receipt['status']==expected and (folder/'control-only.aag').exists()==(expected=='PUBLISHED'),
                'verification gate mutation survived')
        records[name]=receipt
    json_file(out/'controls.json',records)
    return records
