"""Audit the delivered Stage 3 package and its compressed raw evidence without extracting it."""
import hashlib
from pathlib import Path
import tarfile

from verification.common import load_json, require, verify_manifest
from .accept import PACKAGE, inventory


def audit():
    sources=inventory()
    files=verify_manifest(PACKAGE/'SHA256SUMS',PACKAGE)
    require(set(files)|{PACKAGE/'SHA256SUMS'}=={p for p in PACKAGE.rglob('*') if p.is_file()},'package coverage')
    evidence=PACKAGE/'evidence'
    with tarfile.open(evidence/'qualification.tar.gz','r:gz') as archive:
        entries=archive.getmembers()
        require(all(m.isfile() and not Path(m.name).is_absolute() and '..' not in Path(m.name).parts
                    for m in entries),'invalid archive member')
        members={m.name:m for m in entries}
        require(len(entries)==len(members),'duplicate archive entry')
        rows=archive.extractfile('SHA256SUMS').read().decode('ascii').splitlines()
        expected={}
        for row in rows:
            digest,name=row.split('  ',1)
            require(name not in expected,'duplicate manifest entry')
            expected[name]=digest
        require(set(expected)|{'SHA256SUMS'}==set(members),'archive coverage')
        for name,digest in expected.items():
            stream=archive.extractfile(members[name])
            h=hashlib.sha256()
            for chunk in iter(lambda:stream.read(1<<20),b''):
                h.update(chunk)
            require(h.hexdigest()==digest,'changed run entry: '+name)
        import json
        require(json.load(archive.extractfile('sources.json'))==sources,'packaged sources are stale')
        for local, member in [('summary.json','summary.json'),('cases.json','semantic/cases.json'),
                              ('controls.json','adverse/controls.json'),('mutants.json','adverse/mutants.json')]:
            require((evidence/local).read_bytes()==archive.extractfile(member).read(),'summary diverges: '+local)
    print(f'{len(files)} package entries, {len(expected)} archived run entries, {len(sources)} verification inputs')


if __name__=='__main__':
    audit()
