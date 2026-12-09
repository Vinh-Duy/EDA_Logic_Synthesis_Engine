"""Run both current-source checkpoints and seal a fresh Stage 5 acceptance record."""
import argparse
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from time import monotonic
from . import accept_a, accept_b
from .check_limits import run_limits
from .qualify import ROOT, PKG, Run, sha, require, audit_archive, integrity, directory, json_file, seal, sources


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--parent',type=Path,default=ROOT/'build')
    parser.add_argument('--package',type=Path,help='new evidence directory for sealed archives and summary')
    args=parser.parse_args()
    args.parent.mkdir(parents=True,exist_ok=True)
    folder=Path(tempfile.mkdtemp(prefix='stage5-accept-',dir=args.parent)).resolve()
    package=directory(args.package.resolve() if args.package else folder/'package')
    print(folder,flush=True)
    gates={}
    started=monotonic()
    def gate(name,action):
        print(name,flush=True)
        try:
            result=action()
        except Exception as exc:
            gates[name]='FAIL'
            json_file(package/'failure.json',dict(gate=name,reason=str(exc)))
            raise
        else:
            gates[name]='PASS'
            return result
        finally:
            json_file(package/'gates.json',gates)
    inputs=sources(folder/'sources')
    gate('predecessor-integrity',integrity)
    a,b=directory(folder/'a'),directory(folder/'b')
    balance=gate('balancing',lambda:accept_a.execute(a))
    gate('structural-budgets',lambda:run_limits(directory(a/'bound-checks'),a/'bin'))
    gate('seal-current-balancing',lambda:seal(a,package/'integrated-a.tar.gz'))
    rewrite=gate('rewriting',lambda:accept_b.execute(b,a))
    gate('seal-current-rewriting',lambda:seal(b,package/'checkpoint-b.tar.gz'))
    def final():
        require(inputs==balance['sources']==rewrite['sources'] and
                all(sha(ROOT/k)==v for k,v in inputs.items()),'stale implementation identity')
        # The CLI must reject the reserved arm before constructing an artifact.
        forbidden=folder/'forbidden.aag'
        proc=Run(folder).process('reserved-arm',[sys.executable,'-B','-m','stage5.optimize','b5',
            a/'native/chain4/original.aag',forbidden],10,{'PYTHONPATH':str(ROOT)})
        require(proc['exit']==2 and 'invalid choice' in proc['stderr'] and not forbidden.exists(),'reserved arm exposed')
        integrity()
        return {name:audit_archive(package/name) for name in ('integrated-a.tar.gz','checkpoint-b.tar.gz')}
    counts=gate('final-integrity-and-isolation',final)
    for f in ('demonstrations.json','library-summary.json'):
        (package/f).write_bytes((b/f).read_bytes())
    for label,src in [('integrated-a',a),('checkpoint-b',b)]:
        (package/(label+'-summary.json')).write_bytes((src/'summary.json').read_bytes())
    (package/'reserved-arm.process.json').write_bytes((folder/'reserved-arm.process.json').read_bytes())
    json_file(package/'summary.json',dict(status='PASS',gates=gates,archive_entries=counts,
        seconds=round(monotonic()-started,3),sources=inputs))
    print('Stage 5 acceptance passed',flush=True)


if __name__=='__main__':
    main()
