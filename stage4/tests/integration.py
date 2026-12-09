"""Exercise publication with the production verifier and labeled fault injection."""
from contextlib import nullcontext
import errno
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch
from uuid import uuid4

from equivalence import verify as engine, yosys
from equivalence.process import Run
from equivalence.qualification.fixtures import E, N, Pair, change_output
from equivalence.qualification.oracles import exhaustive, z3_check
from equivalence.qualification.suite import audit_primary
from stage4 import optimize as app
from verification.common import ROOT, json_file, load_json, require, resolve_tool, sha
from .graphs import fixtures, scalar

MANDATORY = ('r1', 'r2', 'r3', 'r4', 'constant', 'hand', 'shared', 'cascade', 'duplicates',
             'irreducible', 'unused', 'deep', 'random-00', 'random-05', 'random-18', 'random-27')
Z3_ARMS = ('constant', 'hand', 'shared', 'cascade', 'irreducible', 'deep', 'random-18', 'shared-cleanup')


def witness(original, candidate, result):
    model = result['counterexample']
    bits = model['assignment']
    left, right = (scalar(data, bits) for data in (original, candidate))
    diff = [k for k, (a, b) in enumerate(zip(left, right)) if a != b]
    require(model == dict(status='REPLAYED', assignment=bits, original=left, candidate=right,
                          differing_outputs=diff) and diff, 'independent scalar counterexample mismatch')
    return model


def audit(result, expected, candidate=None):
    work = Path(result['verification_evidence'])
    verification = load_json(work/'result.json')
    gold, emitted = [(work/f).read_bytes() for f in engine.ARTIFACTS]
    audit_primary(verification, work, Pair(gold, emitted, expected), result['request_id'])
    require(engine.digest(gold) == result['original']['sha256'] and
            engine.digest(emitted) == result['candidate']['sha256'], 'wrapper/solver bytes disagree')
    if candidate is not None:
        require(result['status'] == 'PUBLISHED' and candidate.read_bytes() == emitted and
                sha(candidate) == result['publication']['sha256'] == result['candidate']['sha256'] and
                result['verification']['sha256'] == sha(work/'result.json'), 'published artifact identity')
    value = dict(status=expected, outputs=verification['required_outputs'],
                 original_sha256=engine.digest(gold), candidate_sha256=engine.digest(emitted),
                 request_id=result['request_id'], yosys_version=verification['version'],
                 tool_sha256={k: v['sha256'] for k, v in verification['tools'].items()})
    if expected == N:
        value['witness'] = witness(gold, emitted, verification)
    return value


def verified_cases(folder, graphs, build, *, mandatory=MANDATORY):
    folder.mkdir()
    evidence = {}
    support = load_json(engine.TOOL_RECORD)
    tool = Path(resolve_tool('Z3', ('z3',)))
    require(sha(tool) == support['z3']['sha256'], 'unexpected Z3 executable')
    if any(name in Z3_ARMS for name in mandatory):
        prereq = Run(folder).process('z3-version', [tool, '-version'], 10)
        Run.clean(prereq)
        require(prereq['stdout'].startswith('Z3 version 5.4.2 - 64 bit - build hashcode 5ee7c01c'),
                'unexpected Z3 version')
    for name in mandatory:
        case = folder/name
        case.mkdir()
        io = case/'verified.aag'
        source = graphs/name/'original.aag'
        original = source.read_bytes()
        proc = Run(case).process('cli', [sys.executable, '-B', '-m', 'stage4.optimize', source, io,
                                        '--build', build, '--evidence', case], 45,
                                 {'PYTHONPATH': str(ROOT)})
        require(proc['state'] == 'EXITED' and proc['exit'] == 0 and proc['stderr'].startswith('PUBLISHED | '),
                f"{name} publication failed: {proc['stderr']}")
        result = json.loads(proc['stdout'])
        json_file(case/'publication.json', result)
        require(source.read_bytes() == original and io.read_bytes() == (graphs/name/'b2.aag').read_bytes(),
                'CLI altered source or emitted different bytes')
        row = audit(result, E, io)
        if name in Z3_ARMS:
            secondary = case/'z3'
            secondary.mkdir()
            (secondary/'original.aag').write_bytes(original)
            (secondary/'candidate.aag').write_bytes(io.read_bytes())
            z3_row = z3_check(Run(secondary), str(tool), build/'aigtool')
            require(z3_row['status'] == E and z3_row['outputs'] == row['outputs'], 'Z3 cross-check')
            row['z3'] = z3_row
        row['truth'] = exhaustive(original, io.read_bytes())
        require(row['truth']['status'] == E, 'exhaustive external case mismatch')
        row['metrics'] = result['metrics']
        evidence[name] = row
        json_file(folder/'cases.json', evidence)

    if 'shared' in mandatory:
        case = folder/'shared-cleanup'
        case.mkdir()
        pre, post = (graphs/'shared/pre.aag').read_bytes(), (folder/'shared/verified.aag').read_bytes()
        left, right = case/'pre.aag', case/'post.aag'
        left.write_bytes(pre)
        right.write_bytes(post)
        challenge = uuid4().hex
        result = engine.verify(left, right, evidence=case, native=build/'aigtool', challenge=challenge)
        audit_primary(result, Path(result['evidence']), Pair(pre, post, E), challenge)
        z3_work = case/'z3'
        z3_work.mkdir()
        (z3_work/'original.aag').write_bytes(pre)
        (z3_work/'candidate.aag').write_bytes(post)
        z = z3_check(Run(z3_work), str(tool), build/'aigtool')
        x = exhaustive(pre, post)
        require(z['status'] == x['status'] == E, 'independent cleanup verification')
        evidence['shared-cleanup'] = dict(status=result['status'], outputs=result['compared_outputs'],
                                          request_id=challenge, z3=z, truth=x,
                                          original_sha256=engine.digest(pre), candidate_sha256=engine.digest(post))
        json_file(folder/'cases.json', evidence)
    require(set(evidence) == (set(mandatory) | ({'shared-cleanup'} if 'shared' in mandatory else set())),
            'external obligations missing')
    return evidence


def force_solver_deadline(self, label, argv, seconds, env=None):
    """Runs the real executable with a deliberately short outer watchdog."""
    return REAL_PROCESS(self, label, argv, 0.02 if label == 'yosys' else seconds, env)


REAL_PROCESS = Run.process
REAL_VERIFY = engine.verify
REAL_SCRIPT = yosys.script


def stale_request(source, candidate, **kwargs):
    return REAL_VERIFY(source, candidate, **{**kwargs, 'challenge': uuid4().hex})


def tamper_candidate(source, candidate, **kwargs):
    result = REAL_VERIFY(source, candidate, **kwargs)
    require(result['status'] == E, 'tamper setup failed')
    old = candidate.read_bytes()
    candidate.write_bytes(change_output(old, 0))
    json_file(Path(kwargs['evidence'])/'tamper.json', dict(role='candidate', old=engine.digest(old),
              new=sha(candidate)))
    return result


def conflicting_terminal(self, label, argv, seconds, env=None):
    proc = REAL_PROCESS(self, label, argv, seconds, env)
    if label != 'yosys':
        return proc
    require(proc['stdout'].count(yosys.UNSAT) == 1, 'conflicting transcript setup')
    altered = {**proc, 'stdout': proc['stdout'].replace(yosys.UNSAT, yosys.TIMED_OUT + '\n' + yosys.UNSAT)}
    json_file(self.work/'injected-yosys.process.json', altered)
    return altered


def controls(folder, build):
    folder.mkdir()
    root_input = fixtures()['hand']
    selected = {}
    successful = app.optimize
    success_record = None

    def run(label, status, failure=None, *, data=root_input, fault=None, prepare=None, unchanged=True, why=None,
            kind='ordinary CLI infrastructure'):
        case = folder/label
        case.mkdir()
        original, output = case/'input.aag', case/'output.aag'
        original.write_bytes(data)
        if prepare:
            output = prepare(original, output)
        with fault(case, original, output) if fault else nullcontext():
            result = successful(original, output, build=build, evidence=case, timeout=2)
        json_file(case/'invocation.json', result)
        require(result['verification_status'] == status and
                (failure is None or result.get('failure_status') == failure), label + ': ' + str(result))
        require(not why or why in result['reason'], label + ': wrong rejection path')
        require(not unchanged or original.read_bytes() == data, label + ': source modified')
        if label == 'published':
            audit(result, E, output)
        else:
            require(result['status'] == 'REJECTED' and result['publication'] is None, label + ': publication authorized')
            if label not in ('same-path', 'existing', 'hardlink', 'symlink', 'concurrent-winner'):
                require(not os.path.lexists(output), label + ': path exists after rejection')
        selected[label] = dict(kind=kind, record=f'{label}/invocation.json', verification=status,
                               failure=result.get('failure_status'), outcome=result['status'])
        json_file(folder/'controls.json', selected)
        return result

    success_record = run('published', E, kind='real Yosys equivalence')
    prior = load_json(Path(success_record['verification_evidence'])/'result.json')

    def bad_candidate(self, label, argv, seconds, env=None):
        proc = REAL_PROCESS(self, label, argv, seconds, env)
        if label == 'construct':
            candidate = Path(argv[-1])
            candidate.write_bytes(change_output(candidate.read_bytes(), 0))
        return proc

    semantic = run('non-equivalent', N, N, fault=lambda *_: patch.object(Run, 'process', bad_candidate),
                   kind='real Yosys SAT on a fault-injected candidate')
    selected['non-equivalent']['witness'] = audit(semantic, N)['witness']
    error_result = run('solver-error', 'ERROR', 'ERROR', fault=lambda *_: patch.object(
        yosys, 'script', lambda *args: 'stage4_deliberate_invalid_test_command\n' + REAL_SCRIPT(*args)),
        kind='real Yosys execution of deliberately invalid test script')
    proc = load_json(Path(error_result['verification_evidence'])/'yosys.process.json')
    require(proc['state'] == 'EXITED' and proc['exit'] != 0 and 'stage4_deliberate_invalid_test_command' in proc['stderr'],
            'Yosys error control did not execute configured command')
    timeout_result = run('watchdog', 'TIMEOUT', 'TIMEOUT',
                         fault=lambda *_: patch.object(Run, 'process', force_solver_deadline),
                         kind='real Yosys process, injected 20 ms wall-clock budget')
    proc = load_json(Path(timeout_result['verification_evidence'])/'yosys.process.json')
    require(proc['state'] == 'TIMEOUT' and proc['exit'] < 0 and proc['deadline_s'] == 0.02,
            'real process watchdog did not fire')
    run('missing-result', 'ERROR', 'ERROR', fault=lambda *_: patch.object(engine, 'verify', return_value=None),
        why='missing or invalid verification result', kind='synthetic missing return value')

    def missing_evidence(source, candidate, **kwargs):
        result = REAL_VERIFY(source, candidate, **kwargs)
        require(result['status'] == E, 'missing evidence setup failed')
        path = Path(result['evidence'])/'result.json'
        path.rename(path.with_name('withheld-result.json'))
        return result

    run('missing-evidence', E, 'ERROR', fault=lambda *_: patch.object(engine, 'verify', missing_evidence),
        why='result.json', kind='real Yosys result, persisted result withheld')
    run('stale-different-bytes', E, 'ERROR', data=fixtures()['cascade'],
        fault=lambda *_: patch.object(engine, 'verify', return_value=prior), why='stale request identity',
        kind='replayed result from a different genuine publication')
    run('stale-same-bytes', E, 'ERROR', fault=lambda *_: patch.object(engine, 'verify', stale_request),
        why='stale request identity', kind='genuine result issued under a different request nonce')
    run('tampered-candidate', E, 'ERROR', fault=lambda *_: patch.object(engine, 'verify', tamper_candidate),
        why='candidate changed after verification', kind='genuine result followed by candidate modification')

    def changed_original(case, original, output):
        def verify(source, candidate, **kwargs):
            result = REAL_VERIFY(source, candidate, **kwargs)
            require(result['status'] == E, 'source change setup failed')
            original.write_bytes(change_output(original.read_bytes(), 0))
            return result
        return patch.object(engine, 'verify', verify)

    run('tampered-original', E, 'ERROR', fault=changed_original, unchanged=False,
        why='original changed since admission', kind='genuine result followed by injected original modification')

    def malformed_candidate(self, label, argv, seconds, env=None):
        proc = REAL_PROCESS(self, label, argv, seconds, env)
        if label == 'construct':
            Path(argv[-1]).write_bytes(b'garbage\n')
        return proc

    run('invalid-candidate', 'INVALID_INPUT', 'INVALID_INPUT',
        fault=lambda *_: patch.object(Run, 'process', malformed_candidate), kind='malformed serialized candidate')
    run('invalid-original', 'NOT_RUN', 'INVALID_INPUT', data=b'aag 1 1 0 1 0\n2\n',
        kind='malformed input rejected by native reader')
    run('conflicting-terminal', 'ERROR', 'ERROR', fault=lambda *_: patch.object(Run, 'process', conflicting_terminal),
        kind='synthetic timeout line added to a genuine no-model transcript')

    for state in ('UNKNOWN', 'SKIPPED', 'NOT_RUN'):
        run('injected-'+state.lower(), state, state,
            fault=lambda *_, status=state: patch.object(engine, 'verify', return_value={'status': status,
                                                                                         'reason': 'injected test'}),
            kind='synthetic result status')

    run('same-path', 'NOT_RUN', 'ERROR', prepare=lambda source, output: source, why='already exists')

    def preset(source, output):
        output.write_bytes(b'older output')
        return output

    run('existing', 'NOT_RUN', 'ERROR', prepare=preset, why='already exists')
    require((folder/'existing/output.aag').read_bytes() == b'older output', 'old output replaced')

    def alias(source, output):
        os.link(source, output)
        return output

    run('hardlink', 'NOT_RUN', 'ERROR', prepare=alias, why='already exists')
    require((folder/'hardlink/input.aag').samefile(folder/'hardlink/output.aag'), 'hardlink replaced')

    def dangling(source, output):
        output.symlink_to(source.with_name('absent'))
        return output

    run('symlink', 'NOT_RUN', 'ERROR', prepare=dangling, why='already exists')
    require((folder/'symlink/output.aag').is_symlink(), 'symlink replaced')

    def serialization_failure(self, label, argv, seconds, env=None):
        if label == 'construct':
            # The actual C++ no-replace writer must reject a directory at its destination.
            Path(argv[-1]).mkdir()
        return REAL_PROCESS(self, label, argv, seconds, env)

    run('serialization-failure', 'NOT_RUN', 'ERROR',
        fault=lambda *_: patch.object(Run, 'process', serialization_failure),
        kind='real native serializer failure on an occupied candidate path')

    def short_write(case, original, output):
        return patch.object(os, 'fsync', side_effect=OSError(errno.ENOSPC, 'injected staging write failure'))

    run('staging-io', E, 'ERROR', fault=short_write, why='injected staging write failure',
        kind='synthetic fsync failure before publication')

    original_link = os.link

    def racing_link(sealed, output, **kwargs):
        output.write_bytes(b'concurrent winner')
        return original_link(sealed, output, **kwargs)

    run('concurrent-winner', E, 'ERROR', fault=lambda *_: patch.object(os, 'link', racing_link),
        why='File exists', kind='injected competing creation at the atomic no-replace boundary')
    require((folder/'concurrent-winner/output.aag').read_bytes() == b'concurrent winner', 'competing output replaced')
    require(not list(folder.rglob('.eda-stage4-*')), 'staging directory leaked')
    require(len(selected) == 23, 'missing integration obligation')
    return selected
