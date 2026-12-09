"""Fresh qualification utilities. Every numerical oracle reads exact emitted bytes."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from uuid import uuid4

from docs.stage4 import audit_evidence
from equivalence import verify as engine
from equivalence.process import Run
from equivalence.qualification.fixtures import E, N, Pair, aag
from equivalence.qualification.oracles import exhaustive, z3_check
from equivalence.qualification.suite import audit_primary
from stage4.tests.graphs import decode, randomized, stats
from stage4.tests.integration import audit, witness
from verification.common import ROOT, json_file, require, resolve_tool, sha, verify_manifest
from .graph import Graph

PKG = ROOT/'docs/stage5'


def directory(path):
    path.mkdir()
    return path


def integrity():
    require(sha(ROOT/'docs/stage4/SHA256SUMS') == '0d8eca29024aa96cc27fdcd9ac4a63fe094bccdddd8148efdda03cad3ab6aa28',
            'Stage 4 package root changed')
    audit_evidence.main()


def sources(folder):
    paths = sorted([ROOT/'Makefile.stage5', *(ROOT/'stage5').glob('*.py'), *(ROOT/'stage5').glob('*.cpp')])
    for p in paths:
        target = folder/p.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(p.read_bytes())
    return {str(p.relative_to(ROOT)): sha(p) for p in paths}


def build_tools(folder):
    folder = directory(folder/'bin')
    cmd = ['make', '-C', ROOT, '-f', 'Makefile.stage5', f'BUILD={folder}', '-j3',
           'stage5', 'stage5-sanitize', 'test-stage2', 'sanitize-stage2']
    proc = Run(folder.parent).process('build', cmd, 120)
    Run.clean(proc)
    san = directory(folder.parent/'san')
    for name in ('aig-candidate', 'aigtool', 'aig-trial'):
        (san/name).symlink_to(folder/(name+'-san'))
    json_file(folder.parent/'binaries.json', {p.name: sha(p) for p in folder.iterdir() if p.is_file()})
    return folder, san


def chain(n):
    gates = [(2, 4)]
    for i in range(3, n+1):
        gates.append((2*(n+len(gates)), 2*i))
    return aag(n, gates, [2*(2*n-1)])


def cases():
    return {
        'chain4': chain(4), 'chain7': chain(7),
        'arrival': aag(7, [(2,4),(16,6),(18,8),(20,10),(22,12),(24,14)], [26,20,18]),
        'balanced': aag(4, [(2,4),(6,8),(10,12)], [14]),
        'po-boundary': aag(4, [(2,6),(10,4),(12,8)], [14,10,14]),
        'pin-boundary': aag(5, [(2,6),(12,4),(14,8),(12,11)], [16,18]),
        'complement': aag(5, [(2,4),(13,6),(14,8),(16,10)], [18,19,18]),
        'repeated': aag(3, [(2,4),(8,6),(10,2)], [12]),
        'dead': aag(5, [(2,0),(4,1),(2,6),(12,8)], [14,1,0,14]),
        'factor': aag(3, [(2,4),(2,6),(9,11)], [13]),
        'shared-products': aag(3, [(2,4),(2,6),(9,11)], [13,8,10]),
        'reuse': aag(3, [(5,7),(2,4),(2,6),(11,13)], [15,8]),
        'wires': aag(2, [], [3,0,1,3]), 'budget': chain(4),
        **{f'random-{k}': randomized(k) for k in range(8)}}


def signature(data, index):
    n, outputs, gates = decode(data)
    ids = {i: i for i in range(2*n+2)}
    pins, slots = {}, {}
    keys = set()
    for gate, ab in gates.items():
        key = tuple(sorted(ids[lit] for lit in ab))
        node = index.setdefault(key, 2*(n+1+len(index)))
        require(node not in keys, 'noncanonical trial graph')
        keys.add(node)
        ids[gate], ids[gate+1] = node, node+1
        for pin in ab:
            v = ids[pin] & ~1
            pins[v] = pins.get(v, 0) + 1
    for lit in outputs:
        v = ids[lit] & ~1
        slots[v] = slots.get(v, 0) + 1
    graph = Graph(data)
    for orig, key in ids.items():
        if orig % 2 == 0:
            require(graph.pins[orig//2] == pins.get(key, 0) and graph.slots[orig//2] == slots.get(key, 0),
                    'independent reference accounting')
    return keys, {v for v in keys if pins.get(v, 0)+slots.get(v, 0)>1}


def check_trials(work, arm, initial, report):
    data = initial
    rows = json.loads((work/'decisions.json').read_text())
    accepted = 0
    for row in rows:
        require(engine.digest(data) == row['before'], 'stale trial graph')
        if row['decision'] == 'invalid_dependency':
            continue
        candidate = (work/(row['trial']+'.aag')).read_bytes()
        before, after = stats(data), stats(candidate)
        index = {}
        left, shared = signature(data, index)
        right, _ = signature(candidate, index)
        cost = row['cost']
        gain = before['reachable_ands']-after['reachable_ands']
        require(cost['newly_reachable'] == len(right-left) and cost['newly_unreachable'] == len(left-right)
                and cost['shared_retained'] == len(right & shared) and row['gain'] == gain and
                after['defined_ands'] == after['reachable_ands'] == cost['reachable_ands'] and
                cost['output_depths'] == after['output_depths'] and engine.digest(candidate) == row['after'],
                'independent cost or depth disagrees')
        good = all(a <= b for a,b in zip(after['output_depths'], before['output_depths']))
        good &= (gain >= 0 and after['output_depths'] != before['output_depths']) if arm == 'b3' else gain > 0
        require((row['decision'] == 'accept') == good, 'independent objective disagrees')
        if good:
            data = candidate
            accepted += 1
    require(report['evaluations'] == len(rows) <= report['limits']['evaluations'] and
            report['work'] <= report['limits']['work'] and accepted == report['accepted'] <= 4 and
            report['sweeps'] <= 4 and engine.digest(data) == report['result_sha256'], 'budget or final identity')
    return rows


def diagnostic(folder, arm, original, build, limit=64):
    from .search import search
    directory(folder)
    run = Run(folder)
    source, basic, out = (folder/name for name in ('original.aag','b2.aag','diagnostic.aag'))
    source.write_bytes(original)
    proc = run.process('b2', [build/'aig-candidate', source, basic], 10)
    run.clean(proc)
    report = search(arm, basic, out, build/'aig-trial', folder, limit)
    rows = check_trials(folder, arm, basic.read_bytes(), report)
    truth = exhaustive(original, out.read_bytes())
    require(truth['status'] == E, 'diagnostic truth mismatch')
    metrics = json.loads(proc['stdout'])
    json_file(folder/'summary.json', dict(search=report, truth=truth, baseline=metrics, final=stats(out.read_bytes())))
    return report, rows


def verify_pair(folder, left, right, build, expected=E):
    directory(folder)
    nonce = uuid4().hex
    r = engine.verify(left, right, evidence=folder, native=build/'aigtool', challenge=nonce)
    a,b = left.read_bytes(),right.read_bytes()
    audit_primary(r, Path(r['evidence']), Pair(a,b,expected), nonce)
    truth = exhaustive(a,b)
    require(truth['status'] == expected, 'truth/SAT disagreement')
    if expected == N:
        json_file(folder/'independent-replay.json', witness(a,b,r))
    return dict(status=r['status'], truth=truth, sha256=sha(Path(r['evidence'])/'result.json'))


def publication(folder, arm, ref, build, z3=False, limit=64):
    directory(folder)
    output = folder/'published.aag'
    proc = Run(folder).process('cli', [sys.executable,'-B','-m','stage5.optimize',arm,ref/'original.aag',output,
        '--build',build,'--evidence',folder,'--evaluations',str(limit)], 80, {'PYTHONPATH':str(ROOT)})
    Run.clean(proc)
    receipt = json.loads(proc['stdout'])
    json_file(folder/'publication.json', receipt)
    row = audit(receipt,E,output)
    require(output.read_bytes() == (ref/'diagnostic.aag').read_bytes() and
            receipt['search']['b2_sha256'] == sha(ref/'b2.aag'), 'nondeterministic result or baseline')
    if z3:
        tool = Path(resolve_tool('Z3', ('z3',)))
        require(sha(tool) == json.loads(engine.TOOL_RECORD.read_text())['z3']['sha256'], 'Z3 identity')
        secondary = directory(folder/'z3')
        for name in engine.ARTIFACTS:
            (secondary/name).write_bytes((Path(receipt['verification_evidence'])/name).read_bytes())
        row['z3'] = z3_check(Run(secondary), tool, build/'aigtool')
        require(row['z3']['status'] == E, 'Z3 disagreed')
    return row


def seal(folder, destination):
    paths = sorted(p for p in folder.rglob('*') if p.is_file() and not p.is_symlink() and
                   not {'bin','san'}.intersection(p.relative_to(folder).parts))
    manifest = folder/'SHA256SUMS'
    manifest.write_text(''.join(f'{sha(p)}  {p.relative_to(folder)}\n' for p in paths))
    verify_manifest(manifest, folder, len(paths))
    with destination.open('xb') as stream, tarfile.open(fileobj=stream, mode='w:gz') as tar:
        for p in paths+[manifest]:
            tar.add(p, arcname=str(p.relative_to(folder)))
    audit_archive(destination)
    destination.chmod(0o444)


def audit_archive(archive):
    with tarfile.open(archive) as tar:
        require(all(m.isfile() and not Path(m.name).is_absolute() and '..' not in Path(m.name).parts
                    for m in tar.getmembers()), 'non-regular or unsafe evidence member')
        names = tar.getnames()
        manifest = dict(line.split('  ',1)[::-1] for line in tar.extractfile('SHA256SUMS').read().decode().splitlines())
        require(set(names) == set(manifest)|{'SHA256SUMS'} and len(set(names)) == len(names), 'archive membership')
        for name,digest in manifest.items():
            require(hashlib.sha256(tar.extractfile(name).read()).hexdigest() == digest, 'archive hash '+name)
    return len(manifest)
