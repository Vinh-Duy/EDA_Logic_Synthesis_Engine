"""Run fresh balancing qualification. The optional seal path must be new."""
import argparse
from collections import Counter
import inspect
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

from . import balance, graph, search
from . import optimize as app
from .qualify import (ROOT, PKG, directory, cases, diagnostic, verify_pair, publication, integrity,
                      build_tools, sources, seal, Run, E, N, aag, require, sha, json_file, stats, Graph)
from stage4.tests.integration import stale_request, tamper_candidate


def changed(module, old, new, out, label):
    src = inspect.getsource(module)
    require(src.count(old) == 1, 'ambiguous mutation '+label)
    source = src.replace(old,new)
    path = out/(label+'.py')
    path.write_text(source)
    scope = dict(vars(module))
    exec(compile(source, str(path), 'exec'), scope)
    return scope


def guards(out, build, native):
    records = {}
    def mutate(label, module, old, new):
        return changed(module,old,new,out,label)
    for name, old, new, fixture, expected in (
        ('ignore-phase', 'lit % 2 == 0', 'True', 'complement', None),
        ('ignore-po', 'g.pins[node] + g.slots[node]', 'g.pins[node]', 'po-boundary', 'area_regression'),
        ('ignore-pins', 'g.pins[node] + g.slots[node] == 1', 'g.slots[node] == 0', 'pin-boundary', 'area_regression'),
        ('flat-arrival', 'g.depth[lit >> 1]', '0', 'arrival', None)):
        folder = directory(out/name)
        fn = mutate(name,balance,old,new)['proposals']
        base = native/fixture/'b2.aag'
        with patch.object(balance,'proposals',fn):
            report = search.search('b3', base, folder/'diagnostic.aag',build/'aig-trial',folder,64)
        rows = json.loads((folder/'decisions.json').read_text())
        if name == 'ignore-phase':
            records[name] = verify_pair(folder/'sat', native/fixture/'original.aag', folder/'diagnostic.aag',build,N)
        elif expected:
            bad = next((r for r in rows if r['decision'] == expected and r['gain'] < 0), None)
            require(bad is not None, 'ownership mutation survived')
            records[name] = bad
            verify_pair(folder/'equivalence', base, folder/(bad['trial']+'.aag'), build)
        else:
            first = rows[0]['cost']['output_depths'][0]
            require(first == 5 and stats((native/fixture/'diagnostic.aag').read_bytes())['output_depths'][0] == 4,
                    'arrival mutant survived')
            records[name] = dict(first_depth=first, search=report)

    # Two differently associated copies implement the same function; a scalar
    # max or sum would accept a regression at the first positional output.
    gates = [(2,4),(6,8),(10,12),(10,6),(16,8)]
    left,right = out/'mixed-before.aag',out/'mixed-after.aag'
    left.write_bytes(aag(4,gates,[14,18,18]))
    right.write_bytes(aag(4,gates,[18,14,14]))
    verify_pair(out/'mixed-equivalence',left,right,build)
    old,new = [stats(p.read_bytes()) for p in (left,right)]
    wrong = mutate('max-only',graph,'any(new > old for old, new in zip(old_depths, new_depths))',
                   'max(new_depths) > max(old_depths)')['policy']
    args = ('b3',old['reachable_ands'],old['output_depths'],new['reachable_ands'],new['output_depths'])
    require(graph.policy(*args) == 'output_depth_regression' and wrong(*args) == 'accept', 'depth guard survived')
    records['max-only'] = [old,new]
    scope = mutate('ignore-evaluation-cap',search,'len(rows) >= limit or','False or')
    folder = directory(out/'budget-control')
    r = scope['search']('b3', native/'budget/b2.aag',folder/'out.aag',build/'aig-trial',folder,0)
    require(r['evaluations'] > 0, 'budget mutation survived')
    records['ignore-evaluation-cap'] = r

    # A compiled cost reporter that mistakes an inverted output for an extra AND level.
    kernel = (ROOT/'stage5/trial.cpp').read_text()
    token = '<< after.nodes.at(node_id(lit)).depth;'
    require(kernel.count(token)==1, 'depth mutant identity')
    file = out/'bad-depth.cpp'
    file.write_text(kernel.replace(token,'<< after.nodes.at(node_id(lit)).depth + (lit & 1u);'))
    exe = out/'bad-depth'
    Run.clean(Run(out).process('compile-bad-depth',['c++','-std=c++17','-Isrc','-Istage4',file,
        ROOT/'stage4/optimizer.cpp',ROOT/'src/hashed_aig.cpp',ROOT/'src/raw_circuit.cpp','-I'+str(ROOT/'src'),
        '-I'+str(ROOT/'stage4'),'-o',exe],60))
    folder = directory(out/'depth-control')
    search.search('b3',native/'complement/b2.aag',folder/'out.aag',exe,folder,64)
    row = json.loads((folder/'decisions.json').read_text())[0]
    actual = stats((folder/(row['trial']+'.aag')).read_bytes())['output_depths']
    require(actual != row['cost']['output_depths'], 'depth reporter mutant survived')
    records['bad-depth'] = dict(emitted=actual, reported=row['cost']['output_depths'], binary=sha(exe))
    for label,hook in [('stale-request',stale_request),('changed-candidate',tamper_candidate)]:
        folder = directory(out/label)
        with patch.object(app.engine,'verify',hook):
            r = app.optimize('b3',native/'chain4/original.aag',folder/'forbidden.aag',build=build,evidence=folder)
        require(r['status']=='REJECTED' and r['publication'] is None and not (folder/'forbidden.aag').exists()
                and r['verification_status']==E, 'publication control failed')
        records[label] = r
    area = records['ignore-po']
    old = stats((native/'po-boundary/b2.aag').read_bytes())
    wrong = mutate('ignore-area',graph,'if new_count > old_count:', 'if False:')['policy']
    args = ('b3', old['reachable_ands'], old['output_depths'], area['cost']['reachable_ands'],
            area['cost']['output_depths'])
    require(graph.policy(*args)=='area_regression' and wrong(*args)=='accept','area guard mutation survived')
    records['ignore-area'] = area
    json_file(out/'controls.json',records)
    return list(records)


def execute(folder):
    integrity()
    inputs = sources(folder/'sources')
    build,san = build_tools(folder)
    summaries = {}
    fixtures = cases()
    external = {}
    for mode,tools in [('native',build),('sanitizer',san)]:
        parent = directory(folder/mode)
        rows = {}
        for name,data in fixtures.items():
            report,_ = diagnostic(parent/name,'b3',data,tools,0 if name=='budget' else 64)
            rows[name] = report
        summaries[mode] = rows
    require(summaries['native'] == summaries['sanitizer'], 'build modes disagree')
    native = folder/'native'
    require([stats((native/name/'diagnostic.aag').read_bytes())['max_output_depth']
             for name in ('chain4','chain7','arrival')] == [2,3,4], 'depth obligations failed')
    for name in ('balanced','shared-products','factor','wires','dead','budget'):
        require(summaries['native'][name]['accepted']==0 and
                sha(native/name/'diagnostic.aag') == sha(native/name/'b2.aag'), 'unchanged control '+name)
    require(summaries['native']['budget']['stop']=='evaluations', 'budget silently ignored')
    names = [n for n in fixtures if not n.startswith('random-')] + ['random-0']
    for name in names:
        external[name] = publication(folder/('publish-'+name),'b3',native/name,build,
                                    name in ('chain4','arrival','complement','shared-products'),0 if name=='budget' else 64)
    external['san-chain4'] = publication(folder/'san-chain4','b3',folder/'sanitizer/chain4',san,True)
    verify_pair(folder/'b2-attribution',native/'arrival/b2.aag',native/'arrival/diagnostic.aag',build)
    controls = guards(directory(folder/'controls'),build,native)
    integrity()
    require(all(sha(ROOT/key)==value for key,value in inputs.items()), 'sources changed during qualification')
    result = dict(sources=inputs, checkpoint='5A',status='PASS',native=len(fixtures),sanitizer=len(fixtures),
                  external=external,controls=controls)
    json_file(folder/'summary.json',result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--seal',type=Path)
    p.add_argument('--parent',type=Path,default=ROOT/'build')
    args=p.parse_args()
    args.parent.mkdir(parents=True,exist_ok=True)
    folder=Path(tempfile.mkdtemp(prefix='checkpoint-a-',dir=args.parent)).resolve()
    print(folder,flush=True)
    result=execute(folder)
    if args.seal:
        seal(folder,args.seal)
    print(result['checkpoint'],result['status'],flush=True)


if __name__=='__main__':
    main()
