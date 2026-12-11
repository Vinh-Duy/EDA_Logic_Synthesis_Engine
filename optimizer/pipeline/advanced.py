"""Publish one independently selected advanced arm after exact B0 verification."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from uuid import uuid4

from equivalence import verify as engine
from equivalence.process import Outcome, Run
from equivalence.common import ROOT, require, sha
from optimizer.simplification import checked_result
from .search import LIMITS


def optimize(arm, original, output, *, build=ROOT/'build', evidence=ROOT/'build/verification/advanced',
             timeout=10, evaluations=LIMITS['evaluations']):
    nonce = uuid4().hex
    receipt = dict(schema='eda.advanced-optimization/1', request_id=nonce, arm=arm,
                   status='REJECTED', verification_status='NOT_RUN', publication=None)
    phase = 'CONSTRUCTION'
    try:
        require(arm in ('b3','b4'), 'unavailable arm')
        require(type(timeout) is int and 1 <= timeout <= 3600, 'invalid verifier timeout')
        require(type(evaluations) is int and 0 <= evaluations <= LIMITS['evaluations'], 'invalid evaluation budget')
        original, output = Path(original).absolute(), Path(output).absolute()
        output = output.parent.resolve(strict=True) / output.name
        require(not os.path.lexists(output), 'output already exists')
        try:
            gold = engine.read_operand(original)
        except FileNotFoundError as exc:
            raise Outcome('INVALID_INPUT', 'missing original') from exc
        receipt['original'] = dict(path=str(original), sha256=engine.digest(gold), bytes=len(gold))
        evidence = Path(evidence)
        evidence.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix='advanced-', dir=evidence)).resolve()
        receipt['evidence'] = str(work)
        run = Run(work)
        native, basic, kernel = [(Path(build)/name).resolve() for name in ('aigtool', 'aig-candidate', 'aig-trial')]
        identities = {p: sha(p) for p in (native, basic, kernel)}
        receipt['tools'] = {str(p): digest for p, digest in identities.items()}
        with tempfile.TemporaryDirectory(prefix='.eda-advanced-', dir=output.parent, ignore_cleanup_errors=True) as tmp:
            stage = Path(tmp)
            source, candidate = [stage/name for name in engine.ARTIFACTS]
            source.write_bytes(gold)
            source.chmod(0o400)
            b2 = work/'b2.aag'
            proc = run.process('b2', [basic, source, b2], 30)
            if proc['state'] == 'EXITED' and proc['exit'] in (3, 4, 5):
                raise Outcome('INVALID_INPUT' if proc['exit'] == 3 else 'UNSUPPORTED', proc['stderr'].strip())
            run.clean(proc)
            metrics = json.loads(proc['stdout'])
            require(metrics['status'] == 'UNVERIFIED' and metrics['emitted'] == 'b2', 'unrecognized B2')
            receipt['baseline'] = metrics
            b2.chmod(0o400)
            starting_digest = sha(b2)
            proc = run.process('search', [sys.executable, '-B', '-m', 'optimizer.pipeline.search', arm, b2, candidate,
                                         kernel, work, str(evaluations)], 30, {'PYTHONPATH': str(ROOT)})
            run.clean(proc)
            report = json.loads(proc['stdout'])
            data = engine.read_operand(candidate)
            digest = engine.digest(data)
            require(report['status'] == 'UNVERIFIED' and report['emitted'] == arm and
                    report['b2_sha256'] == starting_digest == sha(b2) and report['result_sha256'] == digest and
                    all(sha(p) == d for p, d in identities.items()), 'construction identity mismatch')
            receipt.update(search=report, candidate=dict(sha256=digest, bytes=len(data)))
            phase = 'VERIFICATION'
            result = engine.verify(source, candidate, timeout=timeout, evidence=work, native=native, challenge=nonce)
            receipt.update(verification_status=result['status'], verification_evidence=result['evidence'])
            receipt['verification'] = checked_result(result, work, nonce, (source, candidate), (gold, data),
                                                     dict(path=str(native), sha256=identities[native]), timeout)
            phase = 'PUBLICATION'
            sealed = stage/'verified.aag'
            with sealed.open('xb') as stream:
                stream.write(data)
                os.fchmod(stream.fileno(), 0o400)
                stream.flush()
                os.fsync(stream.fileno())
            require(engine.read_operand(original) == gold and engine.read_operand(candidate) == data and
                    engine.read_operand(sealed) == data, 'artifact changed before publication')
            os.link(sealed, output, follow_symlinks=False)
            receipt.update(status='PUBLISHED', disposition='VERIFIED_UNCHANGED' if digest == starting_digest else
                           'VERIFIED_IMPROVED', publication=dict(path=str(output), sha256=digest, bytes=len(data)))
    except (Outcome, OSError, ValueError, TypeError, KeyError, RuntimeError, MemoryError) as exc:
        receipt.update(failure_phase=phase, failure_status=exc.status if isinstance(exc, Outcome) else 'ERROR',
                       reason=str(exc))
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('arm', choices=['b3','b4'])
    p.add_argument('original', type=Path)
    p.add_argument('output', type=Path)
    p.add_argument('--build', type=Path, default=ROOT/'build')
    p.add_argument('--evidence', type=Path, default=ROOT/'build/verification/advanced')
    p.add_argument('--timeout', type=int, default=10)
    p.add_argument('--evaluations', type=int, default=LIMITS['evaluations'])
    receipt = optimize(**vars(p.parse_args()))
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt['status'] == 'PUBLISHED' else (1 if receipt['verification_status'] == 'NON_EQUIVALENT' else 2)


if __name__ == '__main__':
    raise SystemExit(main())
