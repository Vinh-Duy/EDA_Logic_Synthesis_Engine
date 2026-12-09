"""Run local Stage 6 qualification into a fresh directory and seal its evidence."""
import argparse
import hashlib
from pathlib import Path
import sys
import tarfile
import tempfile
from time import monotonic

from docs.stage5 import audit_evidence
from stage5.qualify import ROOT, Run, audit_archive, build_tools, directory
from verification.common import json_file, load_json, require, sha, verify_manifest
from . import controls, qualification

ANCHOR = 'f56f93442f6222ac65867c5886c24781e0a1f1e534c7889cb2a02e482397d047'


def predecessor():
    p = ROOT/'docs/stage5'
    require(sha(p/'SHA256SUMS')==ANCHOR,'Stage 5 manifest identity')
    audit_evidence.main()
    amendment = load_json(p/'evidence/predecessor-archive-amendment.json')
    hard, regular = [p/'evidence'/name for name in ('development-predecessor-hardlink.tar.gz','predecessor.tar.gz')]
    require(sha(hard)==amendment['original_archive_sha256'] and sha(regular)==amendment['regular_archive_sha256'],
            'archive representation identity')
    with tarfile.open(hard) as old, tarfile.open(regular) as new:
        links = [(m.name,m.linkname) for m in old if m.islnk()]
        require(links==[('controls/hardlink/output.aag','controls/hardlink/input.aag')] and
                len(set(old.getnames()))==len(old.getnames())==len(new.getnames())==1699 and
                set(old.getnames())==set(new.getnames()), 'archive representation membership')
        for name in new.getnames():
            require(hashlib.sha256(old.extractfile(name).read()).digest()==hashlib.sha256(new.extractfile(name).read()).digest(),
                    'hard-link payload mismatch')
    return dict(stage5_manifest=ANCHOR,hard_links=links,payload_hashes=1698)


def identities():
    return {str(p.relative_to(ROOT)):sha(p) for p in sorted([ROOT/'Makefile.stage6',*(ROOT/'stage6').glob('*.py')])}


def seal(folder, archive):
    files = [f for f in sorted(folder.rglob('*')) if f.is_file() and not f.is_symlink()
             and not {'bin','san','mutant-bin','broken-tools'}.intersection(f.relative_to(folder).parts)]
    manifest = folder/'SHA256SUMS'
    manifest.write_text(''.join(f'{sha(p)}  {p.relative_to(folder)}\n' for p in files))
    verify_manifest(manifest,folder,len(files))
    with archive.open('xb') as f, tarfile.open(fileobj=f,mode='w:gz',dereference=True) as tar:
        for p in [*files,manifest]:
            tar.add(p,arcname=str(p.relative_to(folder)))
    require(audit_archive(archive)==len(files),'sealed evidence count')
    return len(files)


def accept(parent, archive=None):
    parent.mkdir(parents=True,exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='stage6-accept-',dir=parent)).resolve()
    print(folder,flush=True)
    started = monotonic()
    gates = {}
    def gate(name, action):
        print(name,flush=True)
        try:
            result=action()
        except Exception as exc:
            gates[name]=dict(status='FAIL',reason=str(exc))
            raise
        else:
            gates[name]=dict(status='PASS')
            return result
        finally:
            json_file(folder/'gates.json',gates)
    inputs=identities()
    json_file(folder/'sources.json',inputs)
    for name in inputs:
        dest=folder/'sources'/name
        dest.parent.mkdir(exist_ok=True,parents=True)
        dest.write_bytes((ROOT/name).read_bytes())
    pred=gate('predecessor-integrity',predecessor)
    build,san=gate('fresh-native-and-sanitizer-build',lambda:build_tools(folder))
    for name,cmd in [('compiler',['c++','--version']),('python',[sys.executable,'--version']),('make',['make','--version'])]:
        Run.clean(Run(folder).process(name,cmd,10))
    cases=directory(folder/'cases')
    rows=gate('trajectory-publication-and-scalability',lambda:qualification.suite(cases,build,san))
    demos=gate('live-arm-isolation-and-matched-allowances',lambda:qualification.arms(directory(folder/'arms'),cases,rows,build))
    mutants,negative=gate('mutations-and-negative-controls',lambda:controls.controls(directory(folder/'controls'),cases,build))
    def final():
        require(identities()==inputs,'live source identity changed')
        require(pred==predecessor(),'predecessor identity changed')
        require(set(rows)==set(qualification.test_cases()) and len(demos)==7,'missing cases')
        require(len(mutants)==17 and len(negative)==12,'missing mutation or negative control')
    gate('final-integrity',final)
    result=dict(gates=gates,sources=inputs,predecessor=pred,cases=len(rows),demonstrations=len(demos),
                native_evaluations=sum(r['evaluations'] for r in rows.values()),mutations=sorted(mutants),
                negative_controls=sorted(negative),seconds=round(monotonic()-started,3))
    json_file(folder/'summary.json',result)
    archive = archive or parent/(folder.name+'.tar.gz')
    count=seal(folder,archive.resolve())
    print(f'{count} hashed evidence files; archive {sha(archive)}',flush=True)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=ROOT/'build')
    p.add_argument('--archive',type=Path,help='fresh destination, existing parent')
    args=p.parse_args()
    accept(args.parent,args.archive)


if __name__=='__main__':
    main()
