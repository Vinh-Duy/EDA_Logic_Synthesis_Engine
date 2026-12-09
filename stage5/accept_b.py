"""Qualify bounded rewriting and bind it to the independently measured B2."""
import argparse
import json
from pathlib import Path
import tarfile
import tempfile

from . import check_rewrite
from . import rewrite_controls
from .check_limits import run_limits
from .qualify import (ROOT,PKG,Run,Graph,build_tools,directory,integrity,cases,diagnostic,publication,
                      sources,seal,sha,json_file,verify_pair,stats,E,aag,require,audit_archive)

CHECKPOINT_A='017c36982fe50ea3db12f9bc93c6a7ab86daed2334a8189c9a357dad076c863e'


def fixtures():
    out=cases()
    pair=[(2,4),(2,5)]
    chain=[(2,4)]+[(2*(2+k)+1,2) for k in range(1,96)]
    out.update({
        'constant-cone':aag(2,[*pair,(6,8)],[10,11,10]),
        'projection':aag(2,[*pair,(7,9)],[11,10,11]),
        'xor':aag(2,[(2,5),(3,4),(7,9)],[11,10]),
        'multi-consumer':aag(4,[(2,4),(2,6),(11,13),(14,8),(15,9)],[17,18,15,14,15]),
        'deep96':aag(2,chain,[196,197]),
    })
    return out


def execute(folder, a_run=None):
    integrity()
    historical=PKG/'evidence/checkpoint-a.tar.gz'
    require(sha(historical)==CHECKPOINT_A and audit_archive(historical)==1001,'missing qualified balancing checkpoint')
    inputs=sources(folder/'sources')
    build,san=build_tools(folder)
    limits=run_limits(directory(folder/'bounds-b'),build,'b4')
    lib=check_rewrite.library_checks(folder)
    summaries={}
    external={}
    for mode,tools in [('native',build),('sanitizer',san)]:
        parent=directory(folder/mode)
        rows={}
        for name,data in fixtures().items():
            report,_=diagnostic(parent/name,'b4',data,tools,0 if name=='budget' else 64)
            check_rewrite.check_cuts((parent/name/'b2.aag').read_bytes())
            rows[name]=report
        summaries[mode]=rows
    native=folder/'native'
    require(summaries['native']==summaries['sanitizer'],'build modes disagree')
    first=summaries['native']
    for name,area in [('factor',2),('reuse',2),('shared-products',3),('chain4',3),('constant-cone',0),('projection',0)]:
        require(first[name]['metrics']['reachable_ands']==area,'rewrite obligation '+name)
    for name in ('chain4','shared-products','budget','wires'):
        require(sha(native/name/'b2.aag')==sha(native/name/'diagnostic.aag'),'expected unchanged: '+name)
    require(first['deep96']['counters']['pruned_cuts']>0,'cut cap not exercised')
    require(first['random-0']['accepted']>=2,'fresh-cut restart case absent')
    reused=next(r for r in json.loads((native/'reuse/decisions.json').read_text()) if r['decision']=='accept')
    require(reused['cost']['reused_instruction_nodes']>=1 and reused['gain']==2, 'missing reuse')
    names=[n for n in fixtures() if not n.startswith('random-')]+['random-0']
    for name in names:
        external[name]=publication(folder/('publish-'+name),'b4',native/name,build,
            name in ('factor','reuse','shared-products','projection','constant-cone','deep96'),0 if name=='budget' else 64)
    external['san-factor']=publication(folder/'san-factor','b4',folder/'sanitizer/factor',san,True)
    verify_pair(folder/'b2-attribution',native/'factor/b2.aag',native/'factor/diagnostic.aag',build)
    controls=rewrite_controls.controls(directory(folder/'controls'),native,build)
    demos={}
    names=('chain4','factor','shared-products','reuse','wires','budget','po-boundary')
    for name in names:
        case=native/name
        b1=case/'b1.aag'
        Run.clean(Run(case).process('pure-hash',[build/'aigtool','hash',case/'original.aag',b1],10))
        if a_run:
            ref=a_run/'native'/name
            a_pub=a_run/('publish-'+name)
        else:
            ref=folder/('balance-'+name)
            diagnostic(ref,'b3',(case/'original.aag').read_bytes(),build,0 if name=='budget' else 64)
            a_pub=folder/('bal-publish-'+name)
            publication(a_pub,'b3',ref,build,False,0 if name=='budget' else 64)
        b_pub=folder/('publish-'+name)
        require(sha(ref/'original.aag')==sha(case/'original.aag') and sha(ref/'b2.aag')==sha(case/'b2.aag'),
                'experimental starting points differ')
        paths=dict(b0=case/'original.aag',b1=b1,b2=case/'b2.aag',b3=a_pub/'published.aag',b4=b_pub/'published.aag')
        entry={arm:dict(sha256=sha(p),**stats(p.read_bytes())) for arm,p in paths.items()}
        for arm,place in [('b3',a_pub),('b4',b_pub)]:
            receipt=json.loads((place/'publication.json').read_text())
            require(receipt['arm']==arm and receipt['search']['b2_sha256']==entry['b2']['sha256']
                    and receipt['publication']['sha256']==entry[arm]['sha256'] and receipt['verification_status']==E,
                    'publication binding for demonstration')
            record=Path(receipt['evidence'])
            entry[arm].update(search=receipt['search'],search_seconds=json.loads((record/'search.process.json').read_text())['elapsed_s'],
                              verification=receipt['verification_status'],
                              decisions=json.loads((record/'decisions.json').read_text()))
        demos[name]=entry
    json_file(folder/'demonstrations.json',demos)
    integrity()
    require(all(sha(ROOT/key)==value for key,value in inputs.items()),'sources changed during qualification')
    result=dict(checkpoint='5B',status='PASS',sources=inputs,starting_checkpoint=CHECKPOINT_A,library=lib,
                native=len(first),sanitizer=len(first),external=external,controls=list(controls),limits=limits)
    json_file(folder/'summary.json',result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=ROOT/'build')
    p.add_argument('--seal',type=Path)
    args=p.parse_args()
    args.parent.mkdir(parents=True,exist_ok=True)
    folder=Path(tempfile.mkdtemp(prefix='checkpoint-b-',dir=args.parent)).resolve()
    print(folder,flush=True)
    result=execute(folder)
    if args.seal:
        seal(folder,args.seal)
    print(result['checkpoint'],result['status'],flush=True)


if __name__=='__main__':
    main()
