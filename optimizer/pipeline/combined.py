"""Publish B5 only after verifying the original against the exact final incumbent."""
import argparse
from dataclasses import asdict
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
from .scheduler import VERSION, Limits

PROOF_FILES = frozenset((*engine.ARTIFACTS, 'check.ys', 'mapping.json', 'import.json', 'miter.json',
                         'inspect-original.aag.process.json', 'inspect-candidate.aag.process.json',
                         'version.process.json', 'yosys.process.json'))


def optimize(original, output, *, build=ROOT/'build', evidence=ROOT/'build/verification/combined',
             timeout=10, limits=Limits(), strategy=VERSION):
    nonce = uuid4().hex
    receipt = dict(schema='eda.combined-optimization/1', arm='b5', strategy=strategy, request_id=nonce,
                   status='REJECTED', verification_status='NOT_RUN', publication=None)
    phase = 'ADMISSION'
    try:
        limits.validate()
        require(strategy == VERSION, 'unknown B5 strategy')
        require(type(timeout) is int and 1 <= timeout <= 3600, 'verification timeout outside 1..3600')
        receipt['config'] = dict(search=asdict(limits), timeout=timeout)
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
        work = Path(tempfile.mkdtemp(prefix='combined-', dir=evidence)).resolve()
        receipt['evidence'] = str(work)
        run = Run(work)
        phase = 'OPTIMIZATION'
        native, basic, kernel = [(Path(build)/name).resolve() for name in ('aigtool', 'aig-candidate', 'aig-trial')]
        tools = {str(p): sha(p) for p in (native, basic, kernel)}
        receipt['tools'] = tools
        with tempfile.TemporaryDirectory(prefix='.eda-combined-', dir=output.parent, ignore_cleanup_errors=True) as tmp:
            stage = Path(tmp)
            source, candidate = [stage/name for name in engine.ARTIFACTS]
            source.write_bytes(gold)
            source.chmod(0o400)
            b2 = work/'b2.aag'
            proc = run.process('b2', [basic, source, b2], 30)
            if proc['state'] == 'EXITED' and proc['exit'] in (3, 4, 5):
                raise Outcome('INVALID_INPUT' if proc['exit'] == 3 else 'UNSUPPORTED', proc['stderr'].strip())
            run.clean(proc)
            baseline = json.loads(proc['stdout'])
            require(baseline['status'] == 'UNVERIFIED' and baseline['emitted'] == 'b2', 'invalid B2 constructor')
            b2.chmod(0o400)
            starting_digest = sha(b2)
            receipt.update(baseline=baseline, b2_sha256=starting_digest)
            proc = run.process('search', [sys.executable, '-B', '-m', 'optimizer.pipeline.scheduler', b2, candidate, kernel,
                                          work, json.dumps(asdict(limits), sort_keys=True)], 30,
                               {'PYTHONPATH': str(ROOT)})
            run.clean(proc)
            report = json.loads(proc['stdout'])
            data = engine.read_operand(candidate)
            final_digest = engine.digest(data)
            require(report['status'] == 'UNVERIFIED' and report['emitted'] == 'b5' and report['strategy'] == strategy
                    and report['limits'] == asdict(limits) and report['b2_sha256'] == starting_digest == sha(b2)
                    and report['result_sha256'] == final_digest and report['decisions_sha256'] == sha(work/'decisions.json')
                    and all(report['before'][k] == v for k, v in baseline['b2'].items())
                    and all(sha(Path(p)) == d for p, d in tools.items()), 'construction identity mismatch')
            receipt.update(search=report, candidate=dict(sha256=final_digest, bytes=len(data)))
            phase = 'VERIFICATION'
            proof = engine.verify(source, candidate, timeout=timeout, evidence=work, native=native, challenge=nonce)
            receipt.update(verification_status=proof.get('status', 'ERROR'), verification_evidence=proof.get('evidence'))
            receipt['verification'] = checked_result(proof, work, nonce, (source, candidate), (gold, data),
                                                      dict(path=str(native), sha256=tools[str(native)]), timeout)
            proof_dir = Path(proof['evidence'])
            require(set(proof['files']) == PROOF_FILES and
                    all(sha(proof_dir/name) == proof['files'][name] for name in PROOF_FILES),
                    'incomplete or changed verification evidence')
            phase = 'PUBLICATION'
            # Same immutable-buffer, same-directory, no-clobber link protocol as B2.
            sealed = stage/'verified.aag'
            with sealed.open('xb') as stream:
                stream.write(data)
                os.fchmod(stream.fileno(), 0o400)
                stream.flush()
                os.fsync(stream.fileno())
            require(engine.read_operand(original) == gold and engine.read_operand(candidate) == data
                    and engine.read_operand(sealed) == data, 'artifact changed before publication')
            disposition = 'VERIFIED_UNCHANGED'
            if report['improvement']:
                disposition = ('VERIFIED_IMPROVED' if report['termination'] == 'CONVERGED'
                               else 'VERIFIED_PARTIALLY_OPTIMIZED')
            os.link(sealed, output, follow_symlinks=False)
            receipt.update(status='PUBLISHED', disposition=disposition,
                           publication=dict(path=str(output), sha256=final_digest, bytes=len(data)))
    except (Outcome, OSError, ValueError, KeyError, AttributeError, TypeError, RuntimeError, MemoryError) as exc:
        receipt.update(failure_phase=phase, failure_status=exc.status if isinstance(exc, Outcome) else 'ERROR',
                       reason=str(exc))
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('arm', choices=['b5'])
    p.add_argument('original', type=Path)
    p.add_argument('output', type=Path)
    p.add_argument('--strategy', choices=[VERSION], default=VERSION)
    p.add_argument('--build', type=Path, default=ROOT/'build')
    p.add_argument('--evidence', type=Path, default=ROOT/'build/verification/combined')
    p.add_argument('--timeout', type=int, default=10)
    for key, default in asdict(Limits()).items():
        p.add_argument('--'+key.replace('_', '-'), type=int, default=default)
    args = vars(p.parse_args())
    args.pop('arm')
    limits = Limits(**{k: args.pop(k) for k in asdict(Limits())})
    receipt = optimize(**args, limits=limits)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt['status'] == 'PUBLISHED' else (1 if receipt['verification_status'] == 'NON_EQUIVALENT' else 2)


if __name__ == '__main__':
    raise SystemExit(main())
