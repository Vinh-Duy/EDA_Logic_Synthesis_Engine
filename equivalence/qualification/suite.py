"""Run named primary/secondary obligations and recheck evidence against this request."""
from pathlib import Path
import shutil
from uuid import uuid4

from verification.common import json_file, load_json, require, resolve_tool, sha
from equivalence import verify as engine, yosys
from .fixtures import cases, E, N
from .oracles import exhaustive, z3_check

PLAN = Path(__file__).with_name('plan.json')


def coverage(results, expected):
    require(set(results) == set(expected), 'missing, stale or extra mandatory case')
    for name, status in expected.items():
        require(results[name]['status'] == status, 'unexpected mandatory result: ' + name)


def audit_primary(result, work, pair, challenge):
    require(result['request_id'] == challenge and Path(result['evidence']) == work, 'stale request identity')
    require(load_json(work/'result.json') == result, 'stale publication')
    require(result['status'] == pair.expected, f"expected {pair.expected}, got {result['status']}: {result['reason']}")
    for name, data in zip(engine.ARTIFACTS, (pair.gold, pair.candidate)):
        require(result['operands'][name]['sha256'] == engine.digest(data) == sha(work/name), 'operand digest mismatch')
    require(set(result['files']) == {f.name for f in work.iterdir() if f.name != 'result.json'}, 'unlisted evidence')
    for name, digest in result['files'].items():
        require(sha(work/name) == digest, 'changed evidence: '+name)
    proc = load_json(work/'yosys.process.json')
    _, _, i, _, o, _ = pair.gold.splitlines()[0].split()
    i, o = int(i), int(o)
    marker = 'STAGE3_COMPLETE_' + challenge
    require((work/'check.ys').read_text() == yosys.script(i, o, result['config']['solver_timeout_s'], marker),
            'query does not belong to this invocation')
    actual = yosys.classify(proc, (work/'model.json').exists(), marker, i)
    require(actual == ('MODEL' if pair.expected == N else E), 'recorded decision disagrees with fresh evidence')
    mapping, count = yosys.audit(work, i, o, proc['stdout'])
    require(count == result['required_outputs'] == result['compared_outputs'] == o and
            mapping == load_json(work/'mapping.json') and sha(work/'mapping.json') == result['mapping_sha256'],
            'output coverage or mapping identity mismatch')
    if pair.expected == N:
        replay = result['counterexample']
        require(replay['status'] == 'REPLAYED' and yosys.witness(work/'model.json', i) == replay['assignment'],
                'missing or stale replay')
        if pair.only:
            require(replay['differing_outputs'] == list(pair.only), 'unexpected differing slots')
        if pair.assignment is not None:
            require(replay['assignment'] == pair.assignment, 'unexpected unique model')
    return i, o


def semantic(out, emissions, native):
    plan = load_json(PLAN)
    expected = {**dict.fromkeys(plan['equivalent'], E), **dict.fromkeys(plan['non_equivalent'], N)}
    pairs = cases(emissions)
    require({n: p.expected for n, p in pairs.items()} == expected, 'fixture generator/plan mismatch')
    trusted = load_json(engine.TOOL_RECORD)['z3']
    z3 = resolve_tool('Z3', ('z3',))
    require(sha(Path(z3)) == trusted['sha256'], 'unqualified Z3 executable')
    zver = engine.Run(out).process('z3-version', [z3, '-version'], 10)
    engine.Run.clean(zver)
    require(zver['stdout'].startswith('Z3 version 5.4.2 - 64 bit - build hashcode 5ee7c01c'), 'unqualified Z3 version')
    records = {}
    for name, pair in pairs.items():
        case = out/name
        case.mkdir()
        lhs, rhs = case/'original [source].aag', case/'candidate ;$ (file).aag'
        lhs.write_bytes(pair.gold)
        rhs.write_bytes(pair.candidate)
        challenge = uuid4().hex
        result = engine.verify(lhs, rhs, evidence=case, native=native, challenge=challenge)
        work, = case.glob('verify-*')
        i, o = audit_primary(result, work, pair, challenge)
        # Qualification has separate files, keeping the primary result's inventory intact.
        secondary = case/'secondary'
        secondary.mkdir()
        for operand in engine.ARTIFACTS:
            shutil.copyfile(work/operand, secondary/operand)
        run = engine.Run(secondary)
        z = z3_check(run, z3, native)
        require(z['status'] == pair.expected and z['outputs'] == o, 'Z3 disagreement')
        if pair.expected == N and pair.only:
            require(z['replay']['differing_outputs'] == list(pair.only), 'Z3 witness slot disagreement')
        if name in plan['exhaustive_outside_bound']:
            require(i > 12, 'invalid exhaustive exclusion')
            truth = dict(status='SKIPPED', reason='more than 12 inputs')
        else:
            truth = exhaustive(pair.gold, pair.candidate)
            require(truth['status'] == pair.expected and truth['outputs'] == o, 'exhaustive disagreement')
            if pair.expected == N:
                truth['replay'] = engine.replay(run, native, truth['first_assignment'], i, o, 'exhaustive')
        require(all(sha(secondary/f) == result['operands'][f]['sha256'] for f in engine.ARTIFACTS),
                'secondary operand identity disagreement')
        records[name] = dict(status=result['status'], request_id=challenge, evidence=work.relative_to(out).as_posix(),
                             hashes={f: result['operands'][f]['sha256'] for f in engine.ARTIFACTS},
                             inputs=i, outputs=o, z3=z, exhaustive=truth, witness=result.get('counterexample'),
                             yosys_seconds=load_json(work/'yosys.process.json')['elapsed_s'],
                             version_seconds=load_json(work/'version.process.json')['elapsed_s'])
        json_file(out/'cases.json', records)
    coverage(records, expected)
    require(sha(Path(z3)) == trusted['sha256'], 'Z3 changed during qualification')
    return records
