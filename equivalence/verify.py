"""Verify two exact combinational ASCII AIGER artifacts with the qualified local Yosys."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from uuid import uuid4

from verification.common import ROOT, json_file, load_json, require, resolve_tool, sha
from .process import Outcome, Run, STREAM_LIMIT
from . import yosys

PROFILE_BYTES = 8 << 20
NETLIST_BYTES = 24 << 20
TOOL_RECORD = ROOT/'docs/stage2/evidence/run/tool-identities.json'
NATIVE = ROOT/'build/aigtool'
ARTIFACTS = ('original.aag', 'candidate.aag')
FILE_LIMITER = ('import os,resource,sys; n=int(sys.argv[1]); '
                'resource.setrlimit(resource.RLIMIT_FSIZE,(n,n)); os.execv(sys.argv[2],sys.argv[2:])')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_operand(path):
    # Open nonblocking so an untrusted FIFO cannot stall admission before fstat.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), 'rb') as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise Outcome('INVALID_INPUT', 'operand must be a regular file')
        if before.st_size > PROFILE_BYTES:
            raise Outcome('UNSUPPORTED', 'operand exceeds profile size bound')
        data = f.read(PROFILE_BYTES + 1)
        after = os.fstat(f.fileno())
        require(len(data) == before.st_size == after.st_size and
                before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns,
                'operand changed while reading')
        return data


def inspect(run, native, name):
    proc = run.process('inspect-'+name, [native, 'inspect', name], 10)
    if proc['state'] == 'EXITED' and proc['exit'] in (3, 4, 5):
        raise Outcome('INVALID_INPUT' if proc['exit'] == 3 else 'UNSUPPORTED', name + ': ' + proc['stderr'].strip())
    run.clean(proc)
    m = re.fullmatch(r'inputs=(\d+)\noutputs=(\d+)\ndefined_ands=(\d+)\nreachable_ands=(\d+)\n', proc['stdout'])
    require(m is not None, 'unrecognized native inspection output')
    i, o, a, live = map(int, m.groups())
    # Cross-check interface counts against the actual bytes prior to any SAT decision.
    with (run.work/name).open('rb') as source:
        require(source.readline(129) == f'aag {i+a} {i} 0 {o} {a}\n'.encode(), 'inspection/header disagreement')
    require(i <= 4096 and 1 <= o <= 4096 and live <= a <= 65536, 'unexpected native shape')
    return dict(inputs=i, outputs=o, ands=a, reachable_ands=live)


def replay(run, native, bits, i, o, label='yosys'):
    require(len(bits) == i and set(bits) <= {'0', '1'}, 'invalid positional assignment')
    rows = []
    for name in ARTIFACTS:
        proc = run.process(label+'-replay-'+name, [native, 'eval', name, bits], 10)
        run.clean(proc)
        require(re.fullmatch(r'[01]{'+str(o)+r'}\n', proc['stdout']) is not None, 'invalid replay output vector')
        rows.append(proc['stdout'][:-1])
    left, right = rows
    differences = [k for k in range(o) if left[k] != right[k]]
    require(bool(differences), 'model failed independent replay')
    return dict(assignment=bits, original=left, candidate=right, differing_outputs=differences, status='REPLAYED')


def tool_identity(tool, native):
    require(sha(TOOL_RECORD) == 'db7c3d7393bd48b7a956874098ceabbc301b5b8c88136e1c5d1b243569932192', 'changed tool qualification record')
    trusted = load_json(TOOL_RECORD)
    entries = {'aigtool': {'path': str(native), 'sha256': sha(native)}}
    require(Path(tool).resolve() == Path(trusted['yosys']['path']).resolve(), 'unqualified Yosys path')
    for key, info in trusted.items():
        if key.startswith('yosys'):
            path = Path(info['path'])
            require(sha(path) == info['sha256'], f'unqualified or changed {key}')
            entries[key] = dict(path=str(path), sha256=info['sha256'])
    return entries


def assert_binding(work, operands):
    for filename, record in operands.items():
        expected = record['sha256']
        require(sha(work/filename) == expected and digest(read_operand(record['path'])) == expected,
                'operand identity changed: ' + filename)


def decide(run, result, paths, native, timeout):
    work = run.work
    native = Path(native).resolve()
    for path, name in zip(paths, ARTIFACTS):
        try:
            data = read_operand(path)
        except FileNotFoundError as error:
            raise Outcome('INVALID_INPUT', 'missing operand: '+str(path)) from error
        (work/name).write_bytes(data)
        (work/name).chmod(0o400)
        result['operands'][name] = dict(path=str(path), sha256=digest(data), bytes=len(data))
    native_before = sha(native)
    for name in ARTIFACTS:
        result['operands'][name]['shape'] = inspect(run, native, name)
    left, right = [result['operands'][name]['shape'] for name in ARTIFACTS]
    i, o = left['inputs'], left['outputs']
    if (i, o) != (right['inputs'], right['outputs']):
        raise Outcome('INTERFACE_MISMATCH', 'ordered input or output counts differ')
    result['required_outputs'] = o
    tool = resolve_tool('YOSYS', ('yowasp-yosys',))
    tools = result['tools'] = tool_identity(tool, native)
    require(tools['aigtool']['sha256'] == native_before, 'native reader changed')
    version = run.process('version', [tool, '-V'], 15, {'YOWASP_MOUNT': '/w=.'})
    run.clean(version)
    require(re.fullmatch(r'Yosys 0\.71 \(git sha1 b4c586fd3, [^\n]+\)\n', version['stdout']) is not None,
            'unqualified Yosys version')
    result['version'] = version['stdout'].strip()
    marker = 'STAGE3_COMPLETE_' + result['request_id']
    program = yosys.script(i, o, timeout, marker).encode('ascii')
    (work/'check.ys').write_bytes(program)
    # The child applies the file cap before replacing itself with the solver.
    # No preexec_fn is used, so multiple threads may safely submit requests.
    proc = run.process('yosys', [sys.executable, '-I', '-B', '-c', FILE_LIMITER, NETLIST_BYTES,
                                 tool, '-Q', '-T', '-s', '/w/check.ys'], timeout + 20, {'YOWASP_MOUNT': '/w=.'})
    model = work/'model.json'
    status = yosys.classify(proc, model.exists(), marker, i)
    if status not in ('EQUIVALENT', 'MODEL'):
        raise Outcome(status, 'Yosys did not complete one conclusive audited SAT query')
    require(all((work/f).stat().st_size < NETLIST_BYTES for f in ('import.json', 'miter.json')),
            'netlist evidence size limit')
    mapping, count = yosys.audit(work, i, o, proc['stdout'])
    require(count == o, 'incomplete output coverage')
    result['compared_outputs'] = count
    json_file(work/'mapping.json', mapping)
    result['mapping_sha256'] = sha(work/'mapping.json')
    if status == 'MODEL':
        require(model.stat().st_size <= STREAM_LIMIT, 'model too large')
        bits = yosys.witness(model, i, proc['stdout'])
        result['counterexample'] = replay(run, native, bits, i, o)
        status = 'NON_EQUIVALENT'
    require((work/'check.ys').read_bytes() == program, 'query changed in flight')
    require(tool_identity(tool, native) == tools, 'tool identity changed in flight')
    return status


def verify(original, candidate, *, timeout=10, evidence=None, native=NATIVE, challenge=None):
    request_id = uuid4().hex if challenge is None else challenge
    result = dict(schema='eda.combinational-equivalence/1', request_id=request_id, backend='yosys',
                  status='ERROR', reason='', operands={}, compared_outputs=0, evidence=None,
                  config=dict(solver_timeout_s=timeout, startup_grace_s=20, stream_limit=STREAM_LIMIT,
                              netlist_file_limit=NETLIST_BYTES, profile='stage1-dense-ascii-v1'))
    paths = [Path(original).absolute(), Path(candidate).absolute()]
    work = None
    try:
        require(isinstance(request_id, str) and re.fullmatch('[0-9a-f]{32}', request_id), 'invalid request identity')
        require(type(timeout) is int and 1 <= timeout <= 3600, 'timeout must be 1..3600 whole seconds')
        parent = Path(evidence) if evidence is not None else ROOT/'build/verification'
        parent.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix='verify-', dir=parent)).resolve()
        result['evidence'] = str(work)
        status = decide(Run(work), result, paths, native, timeout)
        result.update(status=status, reason='all output comparisons UNSAT' if status == 'EQUIVALENT'
                      else 'SAT assignment independently replayed')
    except Outcome as exc:
        result.update(status=exc.status, reason=str(exc))
    except (OSError, ValueError, KeyError, IndexError, TypeError, RuntimeError, MemoryError, subprocess.SubprocessError) as exc:
        result.update(status='ERROR', reason=f'{type(exc).__name__}: {exc}')
    if work is not None:
        try:
            result['files'] = {p.name: sha(p) for p in sorted(work.iterdir()) if p.is_file()}
            if result['status'] in ('EQUIVALENT', 'NON_EQUIVALENT'):
                assert_binding(work, result['operands'])
                require(all(result['files'][f] == result['operands'][f]['sha256'] for f in ARTIFACTS)
                        and result['files']['mapping.json'] == result['mapping_sha256'], 'changed publication evidence')
            pending = work/'result.pending'
            json_file(pending, result)
            pending.rename(work/'result.json')
        except (OSError, ValueError, Outcome) as exc:
            result.update(status='ERROR', reason='evidence publication failed: ' + str(exc))
            try:
                pending = work/'result.pending'
                json_file(pending, result)
                pending.replace(work/'result.json')
            except OSError:
                pass  # stdout/API still report the publication failure.
    return result


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument('original', type=Path)
    arg.add_argument('candidate', type=Path)
    arg.add_argument('--timeout', type=int, default=10, help='SAT seconds; outer watchdog allows 20 additional seconds')
    arg.add_argument('--evidence', type=Path, help='parent for a new private request directory')
    opts = arg.parse_args()
    result = verify(opts.original, opts.candidate, timeout=opts.timeout, evidence=opts.evidence)
    print(json.dumps(result, sort_keys=True))
    print(f"{result['status']} | {result['reason']} | evidence {result['evidence']}", file=sys.stderr)
    return {'EQUIVALENT': 0, 'NON_EQUIVALENT': 1}.get(result['status'], 2)


if __name__ == '__main__':
    raise SystemExit(main())
