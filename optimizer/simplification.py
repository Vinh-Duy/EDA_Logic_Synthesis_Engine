"""Construct a simplified compact AIG (B2), verify its exact bytes, and publish to a new path."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from uuid import uuid4

from equivalence import verify as engine
from equivalence.process import Outcome, Run
from equivalence.common import ROOT, load_json, require, sha

STATUSES = frozenset(('EQUIVALENT', 'NON_EQUIVALENT', 'INTERFACE_MISMATCH', 'INVALID_INPUT',
                      'UNSUPPORTED', 'UNKNOWN', 'TIMEOUT', 'ERROR', 'SKIPPED', 'NOT_RUN'))


def checked_result(result, work, challenge, sources, data, native_identity, timeout):
    require(isinstance(result, dict) and result.get('status') in STATUSES, 'missing or invalid verification result')
    if result['status'] != 'EQUIVALENT':
        raise Outcome(result['status'], result['reason'])
    require(result['schema'] == 'eda.combinational-equivalence/1' and result['backend'] == 'yosys' and
            result['request_id'] == challenge and result['config'] == {
                'solver_timeout_s': timeout, 'startup_grace_s': 20, 'stream_limit': engine.STREAM_LIMIT,
                'netlist_file_limit': engine.NETLIST_BYTES, 'profile': 'stage1-dense-ascii-v1',
            }, 'stale request identity or unexpected verification configuration')
    evidence = Path(result['evidence'])
    require(evidence == evidence.resolve() and evidence.parent == work and evidence.name.startswith('verify-'),
            'unexpected verification evidence directory')
    record = evidence / 'result.json'
    require(load_json(record) == result, 'verification result differs from persisted evidence')
    require(result['tools']['aigtool'] == native_identity, 'unexpected native verifier identity')
    trusted = load_json(engine.TOOL_RECORD)
    qualified = {k: {'path': v['path'], 'sha256': v['sha256']} for k, v in trusted.items() if k.startswith('yosys')}
    reported = {k: v for k, v in result['tools'].items() if k.startswith('yosys')}
    require(reported == qualified and result['version'].startswith('Yosys 0.71 (git sha1 b4c586fd3, '),
            'unexpected qualified solver identity')
    require(set(result['operands']) == set(engine.ARTIFACTS), 'incomplete verified operands')
    for name, path, snapshot in zip(engine.ARTIFACTS, sources, data):
        operand = result['operands'][name]
        expected_digest = engine.digest(snapshot)
        require(operand['path'] == str(path) and operand['bytes'] == len(snapshot) and
                operand['sha256'] == expected_digest == result['files'][name] and
                engine.read_operand(evidence / name) == snapshot, 'verification operand identity mismatch: ' + name)

    left, right = (result['operands'][name]['shape'] for name in engine.ARTIFACTS)
    require(left['inputs'] == right['inputs'] and 0 < left['outputs'] == right['outputs'] ==
            result['required_outputs'] == result['compared_outputs'], 'incomplete positional comparison')
    mapping = result['mapping_sha256']
    require(sha(evidence / 'mapping.json') == mapping == result['files']['mapping.json'] and
            'counterexample' not in result, 'unexpected mapping or witness')
    return {'request_id': challenge, 'result': str(record), 'sha256': engine.digest(record.read_bytes()),
            'tools': result['tools'], 'config': result['config'], 'compared_outputs': result['compared_outputs']}


def optimize(original, output, *, build=ROOT/'build', evidence=None, timeout=10):
    challenge = uuid4().hex
    result = dict(schema='eda.basic-optimization/1', request_id=challenge, status='REJECTED',
                  verification_status='NOT_RUN', reason='', evidence=None, publication=None)
    try:
        require(type(timeout) is int and 1 <= timeout <= 3600, 'timeout must be 1..3600 whole seconds')
        original = Path(original).absolute()
        requested = Path(output).absolute()
        output = requested.parent.resolve(strict=True) / requested.name
        result['requested_output'] = str(output)
        if os.path.lexists(output):
            raise Outcome('ERROR', 'output path already exists; choose a new path')
        try:
            original_bytes = engine.read_operand(original)
        except FileNotFoundError as exc:
            raise Outcome('INVALID_INPUT', 'missing original: ' + str(original)) from exc
        result['original'] = dict(path=str(original), sha256=engine.digest(original_bytes), bytes=len(original_bytes))

        build = Path(build).resolve()
        builder, native = ((build / name).resolve() for name in ('aig-candidate', 'aigtool'))
        optimizer_digest = sha(builder)
        native_identity = dict(path=str(native), sha256=sha(native))
        parent = Path(evidence) if evidence is not None else ROOT/'build/verification/simplification'
        parent.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix='optimize-', dir=parent)).resolve()
        result['evidence'] = str(work)
        with tempfile.TemporaryDirectory(prefix='.eda-simplify-', dir=output.parent,
                                         ignore_cleanup_errors=True) as stage_dir:
            stage = Path(stage_dir)
            source, candidate = (stage / name for name in engine.ARTIFACTS)
            source.write_bytes(original_bytes)
            source.chmod(0o400)
            run = Run(work)
            process = run.process('construct', [builder, source, candidate], 30)
            if process['state'] == 'EXITED' and process['exit'] in (3, 4, 5):
                status = 'INVALID_INPUT' if process['exit'] == 3 else 'UNSUPPORTED'
                raise Outcome(status, process['stderr'].strip())
            run.clean(process)
            require(sha(builder) == optimizer_digest, 'optimizer changed during construction')
            metrics = json.loads(process['stdout'])
            require(metrics['status'] == 'UNVERIFIED' and metrics['emitted'] == 'b2', 'invalid optimizer summary')
            del metrics['status']
            result.update(metrics=metrics, optimizer=dict(path=str(builder), sha256=optimizer_digest,
                                                         elapsed_s=process['elapsed_s']))
            candidate_bytes = engine.read_operand(candidate)
            candidate_digest = engine.digest(candidate_bytes)
            result['candidate'] = dict(sha256=candidate_digest, bytes=len(candidate_bytes))

            verification = engine.verify(source, candidate, timeout=timeout, evidence=work, native=native,
                                         challenge=challenge)
            if isinstance(verification, dict):
                result['verification_status'] = verification.get('status', 'ERROR')
                result['verification_evidence'] = verification.get('evidence')
            else:
                result['verification_status'] = 'ERROR'
            result['verification'] = checked_result(verification, work, challenge, (source, candidate),
                                                    (original_bytes, candidate_bytes), native_identity, timeout)

            # Materialize only the immutable buffer that was bound to the verifier's
            # exact input. A pathname swap after validation cannot substitute a candidate.
            sealed = stage / 'verified.aag'
            with sealed.open('xb') as stream:
                stream.write(candidate_bytes)
                os.fchmod(stream.fileno(), 0o400)
                stream.flush()
                os.fsync(stream.fileno())
            require(engine.read_operand(candidate) == candidate_bytes, 'candidate changed after verification')
            require(engine.read_operand(original) == original_bytes, 'original changed since admission')
            require(engine.read_operand(sealed) == candidate_bytes, 'publication buffer differs from verified bytes')
            publication = dict(path=str(output), sha256=candidate_digest, bytes=len(candidate_bytes))
            os.link(sealed, output, follow_symlinks=False)
            result.update(status='PUBLISHED', reason='verified equivalent and atomically published', publication=publication)
    except Outcome as exc:
        result.update(reason=str(exc), failure_status=exc.status)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, MemoryError) as exc:
        result.update(reason=f'{type(exc).__name__}: {exc}', failure_status='ERROR')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('original', type=Path)
    parser.add_argument('output', type=Path, help='new path in an existing directory')
    parser.add_argument('--build', type=Path, default=ROOT/'build', help='directory containing aigtool and aig-candidate')
    parser.add_argument('--evidence', type=Path, help='parent for a fresh verification evidence directory')
    parser.add_argument('--timeout', type=int, default=10, help='SAT seconds, with a 20-second watchdog allowance')
    args = parser.parse_args()
    result = optimize(args.original, args.output, build=args.build, evidence=args.evidence, timeout=args.timeout)
    print(json.dumps(result, sort_keys=True))
    print(f"{result['status']} | {result['reason']}", file=sys.stderr)
    if result['status'] == 'PUBLISHED':
        return 0
    return 1 if result['verification_status'] == 'NON_EQUIVALENT' else 2


if __name__ == '__main__':
    raise SystemExit(main())
