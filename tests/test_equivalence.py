"""End-to-end portable SAT verification, counterexample replay, and fail-closed B2-B5 tests."""
import argparse
from copy import deepcopy
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import tempfile
from unittest.mock import patch
from uuid import uuid4

from equivalence import portable, verify as engine, yosys
from equivalence.common import EXAMPLES, FIXTURES, ROOT, json_file, load_json, require, resolve_tool, sha
from equivalence.oracles import exhaustive
from equivalence.process import Run
from optimizer.pipeline.scheduler import Limits
from tests.test_search import aag


def change_output(data, slot, literal=None):
    lines = data.decode('ascii').splitlines()
    pos = 1 + int(lines[0].split()[2]) + slot
    lines[pos] = str(int(lines[pos]) ^ 1 if literal is None else literal)
    return ('\n'.join(lines) + '\n').encode('ascii')


def resolve_optional(explicit, setting, names):
    if explicit:
        return Path(explicit).resolve(strict=True)
    try:
        return Path(resolve_tool(setting, names)).resolve(strict=True)
    except ValueError:
        return None


def run_suite(build, yosys_path=None, z3_path=None):
    native = build / 'aigtool'
    launcher = resolve_optional(yosys_path, 'YOSYS', ('yowasp-yosys',))
    require(launcher is not None, 'no existing yowasp-yosys executable; set YOSYS or pass --yosys')
    z3 = resolve_optional(z3_path, 'Z3', ('z3',))

    with tempfile.TemporaryDirectory(prefix='aig-equivalence-tests-') as tmp_str:
        tmp = Path(tmp_str).resolve()
        work = tmp / 'session'
        work.mkdir()

        # Unqualified direct call to equivalence.verify must fail closed.
        direct = engine.verify(EXAMPLES / 'original.aag', EXAMPLES / 'equivalent.aag',
                               evidence=tmp / 'direct', native=native)
        require(direct['status'] == 'ERROR' and 'qualification required' in direct['reason'],
                'direct unqualified verify did not fail closed')

        # 1. Portable qualification (with Z3 cross-check if installed).
        session = portable.Session(work, native, launcher)
        summary = session.qualify(z3)
        require(summary['profile'] == portable.PROFILE and
                summary['cases']['equivalent']['status'] == 'EQUIVALENT' and
                summary['cases']['fault']['status'] == 'NON_EQUIVALENT', 'qualification failed')

        # 2. Positive & negative verification and independent counterexample replay.
        pos = session.verify(EXAMPLES / 'original.aag', EXAMPLES / 'equivalent.aag',
                             native=native, evidence=work)
        require(pos['status'] == 'EQUIVALENT' and pos['compared_outputs'] == 4 and
                'counterexample' not in pos, 'positive verification failed')

        neg = session.verify(EXAMPLES / 'original.aag', EXAMPLES / 'fault.aag',
                             native=native, evidence=work)
        require(neg['status'] == 'NON_EQUIVALENT' and neg['counterexample'] == {
            'status': 'REPLAYED',
            'assignment': '111',
            'original': '1001',
            'candidate': '1011',
            'differing_outputs': [2],
        }, 'negative verification or counterexample replay mismatch')

        # Multi-output positional mismatch and input-swap sensitivity.
        wide = (FIXTURES / 'wide.aag').read_bytes()
        wide_src = tmp / 'wide.aag'
        wide_src.write_bytes(wide)
        wide_flip = tmp / 'wide-flip.aag'
        wide_flip.write_bytes(change_output(wide, 11))
        res_flip = session.verify(wide_src, wide_flip, native=native, evidence=work)
        require(res_flip['status'] == 'NON_EQUIVALENT' and
                res_flip['counterexample']['differing_outputs'] == [11], 'output slot 11 mismatch missed')

        # Interface mismatch, malformed, and unsupported inputs fail closed.
        tiny = aag(1, [], [2])
        lhs, rhs = tmp / 'lhs.aag', tmp / 'rhs.aag'
        lhs.write_bytes(tiny)
        for label, payload, expected in (
            ('extra-input', aag(2, [], [2]), 'INTERFACE_MISMATCH'),
            ('extra-output', aag(1, [], [2, 3]), 'INTERFACE_MISMATCH'),
            ('malformed', tiny[:-1], 'INVALID_INPUT'),
            ('latch', b'aag 2 1 1 1 0\n', 'UNSUPPORTED'),
            ('symbols', tiny + b'i0 a\no0 b\n', 'UNSUPPORTED'),
            ('comments', tiny + b'c\ncomment\n', 'UNSUPPORTED'),
        ):
            rhs.write_bytes(payload)
            out = session.verify(lhs, rhs, native=native, evidence=work)
            require(out['status'] == expected, f'{label}: expected {expected}, got {out["status"]}')

        # Classifier and miter-audit fail-closed controls on real proof artifacts.
        proof_dir = Path(pos['evidence'])
        proc = load_json(proof_dir / 'yosys.process.json')
        marker = engine.MARKER_PREFIX + pos['request_id']
        for bad_proc, has_model, expected in (
            ({**proc, 'stdout': ''}, False, 'ERROR'),
            ({**proc, 'exit': 1}, False, 'ERROR'),
            ({**proc, 'stderr': 'diagnostic'}, False, 'ERROR'),
            ({**proc, 'stdout': proc['stdout'].replace(yosys.UNSAT, yosys.TIMED_OUT + '\n' + yosys.UNSAT)}, False, 'ERROR'),
            ({**proc, 'stdout': proc['stdout'].replace(yosys.UNSAT, yosys.UNKNOWN)}, False, 'UNKNOWN'),
            ({**proc, 'stdout': proc['stdout'].replace(yosys.UNSAT, yosys.TIMED_OUT)}, False, 'TIMEOUT'),
            (proc, True, 'ERROR'),
        ):
            require(yosys.classify(bad_proc, has_model, marker, 3) == expected, 'classifier control failed')

        altered_net = tmp / 'altered-net'
        altered_net.mkdir()
        shutil.copyfile(proof_dir / 'import.json', altered_net / 'import.json')
        design = load_json(proof_dir / 'miter.json')
        reduce_cell = next(c for c in design['modules']['comparison']['cells'].values() if c['type'] == '$reduce_and')
        reduce_cell['connections']['A'].pop()
        reduce_cell['parameters']['A_WIDTH'] = format(3, '032b')
        json_file(altered_net / 'miter.json', design)
        try:
            yosys.audit(altered_net, 3, 4, proc['stdout'])
        except ValueError:
            pass
        else:
            raise ValueError('miter audit admitted missing output comparator')

        # 3. Verified B2, B3, B4, B5 optimization workflows & exhaustive checks.
        opt_dir = tmp / 'verified-outputs'
        opt_dir.mkdir()
        published = {}
        for label, arm, inp in (
            ('b2-baseline', 'b2', FIXTURES / 'baseline.aag'),
            ('b3-chain4', 'b3', EXAMPLES / 'chain4.aag'),
            ('b4-factor', 'b4', EXAMPLES / 'factor.aag'),
            ('b5-baseline', 'b5', FIXTURES / 'baseline.aag'),
        ):
            dest = opt_dir / f'{label}.aag'
            receipt = session.optimize(arm, inp, dest, build=build, evidence=work)
            require(receipt['status'] == 'PUBLISHED' and receipt['verification_status'] == 'EQUIVALENT' and
                    dest.is_file() and sha(dest) == receipt['publication']['sha256'], f'{label} failed')
            truth = exhaustive(inp.read_bytes(), dest.read_bytes())
            require(truth['status'] == 'EQUIVALENT', f'{label} exhaustive check failed')
            published[label] = receipt['publication']['sha256']

        # 4. Fail-closed publication controls.
        # Existing destination must never be overwritten.
        existing = opt_dir / 'existing.aag'
        existing.write_bytes(b'preserve-me')
        r_exist = session.optimize('b2', FIXTURES / 'baseline.aag', existing, build=build, evidence=work)
        require(r_exist['status'] == 'REJECTED' and existing.read_bytes() == b'preserve-me', 'existing file overwritten')

        # Dangling symlink must never be followed or replaced.
        symlink = opt_dir / 'dangling.aag'
        symlink.symlink_to(opt_dir / 'absent.aag')
        r_sym = session.optimize('b2', FIXTURES / 'baseline.aag', symlink, build=build, evidence=work)
        require(r_sym['status'] == 'REJECTED' and symlink.is_symlink(), 'symlink replaced')

        # Injected non-EQUIVALENT verdicts must reject publication cleanly.
        for injected in ('NON_EQUIVALENT', 'TIMEOUT', 'UNKNOWN', 'ERROR'):
            out_path = opt_dir / f'reject-{injected.lower()}.aag'
            with patch.object(session, 'verify', return_value={'status': injected, 'reason': 'injected', 'evidence': None}):
                r_inj = session.optimize('b5', FIXTURES / 'baseline.aag', out_path, build=build, evidence=work)
            require(r_inj['status'] == 'REJECTED' and not out_path.exists(), f'injected {injected} published')

        # Stale request nonce must reject publication.
        real_verify = session.verify

        def stale_verify(src, cand, **kw):
            return real_verify(src, cand, **{**kw, 'challenge': uuid4().hex})

        stale_out = opt_dir / 'stale.aag'
        with patch.object(session, 'verify', stale_verify):
            r_stale = session.optimize('b2', FIXTURES / 'baseline.aag', stale_out, build=build, evidence=work)
        require(r_stale['status'] == 'REJECTED' and not stale_out.exists(), 'stale request published')

        # Invalid B5 limits fail closed at admission.
        bad_out = opt_dir / 'bad-limit.aag'
        r_bad = session.optimize('b5', FIXTURES / 'baseline.aag', bad_out, build=build, evidence=work,
                                 limits=replace(Limits(), evaluations=-1))
        require(r_bad['status'] == 'REJECTED' and r_bad['failure_phase'] == 'ADMISSION' and not bad_out.exists(),
                'invalid B5 limit admitted')

    return {
        'group': 'equivalence',
        'profile': summary['profile'],
        'yosys_version': summary['version'],
        'z3_checked': z3 is not None,
        'published': sorted(published),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, default=ROOT / 'build')
    parser.add_argument('--yosys', help='existing yowasp-yosys launcher, or set YOSYS')
    parser.add_argument('--z3', help='optional existing Z3 executable, or set Z3')
    args = parser.parse_args()
    print(json.dumps(run_suite(args.build.resolve(), args.yosys, args.z3), sort_keys=True))


if __name__ == '__main__':
    main()
