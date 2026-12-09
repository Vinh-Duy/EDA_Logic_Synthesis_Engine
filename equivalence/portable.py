"""Public-v1 SAT verification and verified optimization with local qualification."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import FunctionType, SimpleNamespace

from equivalence import verify as frozen, yosys
from equivalence.process import Outcome, Run
from equivalence.qualification.oracles import exhaustive, z3_check
from stage4.optimize import checked_result, optimize as basic
from stage5.optimize import optimize as advanced
from stage6.optimize import optimize as combined
from verification.common import ROOT, json_file, load_json, require, sha

PROFILE = 'eda.local-yowasp/1'
FIXTURES = ROOT / 'docs/stage0/feasibility'
QUALIFICATION_FIXTURES = {
    'original': '8a31280911fbf5fa9ca352e390b5f70160fa16e152f92a72990a73808e11ee79',
    'equivalent': '7d191b1027b57ee5ac789702e9fc5c6549bbc97fbcc7401f78f2b95800dbe274',
    'fault': '5dda9a67278c7f1ba8dd5069842de9e39d2cf9e094d9b0a3916884d6d96b09e8',
}

# Run with the launcher's interpreter and import search root. The WASM path
# and cache key follow the supported YoWASP runtime's actual loading convention.
RUNTIME_PATHS = """
import hashlib
import json
from pathlib import Path
import sys

sys.path[0] = sys.argv[1]
import platformdirs
import wasmtime
import yowasp_runtime
import yowasp_yosys

wasm = Path(yowasp_yosys.__file__).with_name("yosys.wasm")
cache = (Path(platformdirs.user_cache_dir("YoWASP", appauthor=False)) /
         "yowasp_yosys" / wasm.name / hashlib.sha1(wasm.read_bytes()).hexdigest())
library = Path(wasmtime._ffi.dll._name)
print(json.dumps({
    "yosys_python": sys.executable, "yosys_entry": yowasp_yosys.__file__,
    "yosys_runtime": yowasp_runtime.__file__, "yosys_wasm": str(wasm),
    "yosys_cache": str(cache), "yosys_wasmtime": str(library),
}))
"""


def existing_tool(explicit, name, setting):
    path = shutil.which(str(explicit) if explicit else os.environ.get(setting, name))
    require(path is not None, f'no existing {name} executable; set {setting} or pass --{setting.lower()}')
    return Path(path).resolve(strict=True)


def identities(paths):
    return {key: dict(path=str(path), sha256=sha(path)) for key, path in paths.items()}


def bind(function, **bindings):
    # Use a private globals dictionary for each borrowed function. This keeps
    # the historical entry points and their normal module state untouched.
    scoped = FunctionType(function.__code__, {**function.__globals__, **bindings},
                          function.__name__, function.__defaults__, function.__closure__)
    scoped.__kwdefaults__ = function.__kwdefaults__
    return scoped


def solver_paths(run, launcher):
    with launcher.open('rb') as stream:
        shebang = re.fullmatch(rb'#!(/[^\s]+)\n', stream.readline(4096))
        entry = stream.read(4096)
    require(shebang is not None and b'from yowasp_yosys import _run_yosys_argv' in entry and
            b'sys.exit(_run_yosys_argv())' in entry, 'expected a direct Python YoWASP Yosys launcher')
    python = Path(os.fsdecode(shebang[1]))
    proc = run.process('runtime', [python, '-B', '-c', RUNTIME_PATHS, launcher.parent], 15)
    run.clean(proc)
    paths = {name: Path(path).resolve(strict=True) for name, path in json.loads(proc['stdout']).items()}
    require(paths['yosys_python'] == python.resolve(), 'launcher interpreter mismatch')
    require(all(path.is_file() for path in paths.values()), 'YoWASP requires an existing WASM and warm cache')
    return {'yosys': launcher, **paths}


class Session:
    def __init__(self, work, native, launcher):
        self.work = work
        self.native = native.resolve(strict=True)
        self.record = work / 'tool-identities.json'
        self.paths = {**solver_paths(Run(work), launcher), 'aigtool': self.native}
        self.expected = identities(self.paths)
        self.qualified = None
        decide = bind(frozen.decide, resolve_tool=lambda *_: str(launcher), tool_identity=self.tool_identity)
        self.check_pair = bind(frozen.verify, decide=decide)

    def tool_identity(self, tool, native):
        require(Path(tool) == self.paths['yosys'] and Path(native) == self.native,
                'unexpected launcher or native reader')
        current = identities(self.paths)
        require(current == self.expected, 'verifier tool changed since qualification began')
        return current

    def qualify(self, z3=None):
        original = FIXTURES / 'original.aag'
        results = {}
        z3_identity = identities({'z3': z3}) if z3 else None
        if z3:
            proc = Run(self.work).process('z3-version', [z3, '-version'], 15)
            Run.clean(proc)
            require(proc['stdout'].startswith('Z3 version '), 'unexpected Z3 version response')
            z3_version = proc['stdout'].strip()
        for name, expected in [('equivalent', 'EQUIVALENT'), ('fault', 'NON_EQUIVALENT')]:
            candidate = FIXTURES / f'{name}.aag'
            result = self.check_pair(original, candidate, native=self.native, evidence=self.work)
            require(result['status'] == expected, f"qualification {name}: {result['status']}: {result['reason']}")
            proof = Path(result['evidence'])
            operands = [frozen.read_operand(proof / f) for f in frozen.ARTIFACTS]
            require([frozen.digest(data) for data in operands] ==
                    [QUALIFICATION_FIXTURES[key] for key in ('original', name)], 'qualification fixture bytes changed')
            truth = exhaustive(*operands)
            mapping = load_json(proof / 'mapping.json')
            ports = {**{f'p{k}': f'$aiger$i{k+1}' for k in range(3)},
                     **{f'q{k}': f'$aiger$o{k}' for k in range(4)}}
            require(set(mapping) == set(yosys.ARMS) and
                    all({alias: row['imported_name'] for alias, row in side.items()} == ports
                        for side in mapping.values()), 'qualification positional mapping differs')
            require(result['compared_outputs'] == 4 and truth['outputs'] == 4 and truth['status'] == expected,
                    'qualification decisions disagree')
            if name == 'fault':
                replay = result['counterexample']
                require(replay['status'] == 'REPLAYED' and replay['assignment'] == truth['first_assignment'] == '111'
                        and truth['differing_rows'] == 1 and replay['differing_outputs'] == [2],
                        'qualification SAT witness differs')
            proc = load_json(proof / 'yosys.process.json')
            marker = 'STAGE3_COMPLETE_' + result['request_id']
            model = name == 'fault'
            # Challenge the real transcript with an adverse diagnostic and a
            # conflicting solver terminal, and check an outer watchdog outcome.
            conflict = proc['stdout'].replace(marker, f'{yosys.UNSAT}\n{marker}')
            require(yosys.classify({**proc, 'stderr': 'unexpected diagnostic'}, model, marker, 3) == 'ERROR' and
                    yosys.classify({**proc, 'stdout': conflict}, model, marker, 3) == 'ERROR' and
                    yosys.classify({**proc, 'state': 'TIMEOUT'}, model, marker, 3) == 'TIMEOUT',
                    'qualification classifier did not fail closed')
            case = dict(status=expected, truth=truth, proof=str(proof), result_sha256=sha(proof / 'result.json'),
                        classifier_controls=['diagnostic rejected', 'conflicting terminal rejected', 'timeout'])
            if z3:
                cross = Path(tempfile.mkdtemp(prefix='z3-', dir=self.work))
                for operand in frozen.ARTIFACTS:
                    (cross / operand).write_bytes(frozen.read_operand(proof / operand))
                check = z3_check(Run(cross), z3, self.native)
                require(check['status'] == expected and check['outputs'] == 4 and
                        check['tool_sha256'] == z3_identity['z3']['sha256'], 'Z3 qualification disagrees')
                if model:
                    require(check['replay'] == result['counterexample'], 'Z3 replay disagrees')
                case.update(z3=check, z3_evidence=str(cross))
            results[name] = case
        self.tool_identity(self.paths['yosys'], self.native)
        if z3:
            require(identities({'z3': z3}) == z3_identity, 'Z3 changed during qualification')
        json_file(self.record, self.expected)
        self.record.chmod(0o400)
        summary = dict(profile=PROFILE, version=result['version'], tools=self.expected, cases=results)
        if z3:
            summary.update(z3_version=z3_version, z3_tool=z3_identity['z3'])
        json_file(self.work / 'qualification.json', summary)
        self.qualified = sha(self.record)
        return summary

    def verify(self, original, candidate, *, native, **options):
        require(self.qualified is not None and sha(self.record) == self.qualified, 'local qualification is missing or changed')
        return self.check_pair(original, candidate, native=native, **options)

    def optimize(self, arm, original, output, **options):
        # The publishers still validate the persisted proof and exact operands,
        # and still control the atomic no-clobber publication.
        engine = SimpleNamespace(**{**vars(frozen), 'verify': self.verify, 'TOOL_RECORD': self.record})
        check = bind(checked_result, engine=engine)

        def qualified_result(*args):
            receipt = check(*args)
            require(sha(self.record) == self.qualified and receipt['tools'] ==
                    self.tool_identity(self.paths['yosys'], self.native), 'qualification changed before publication')
            return receipt

        publisher = {'b2': basic, 'b3': advanced, 'b4': advanced, 'b5': combined}[arm]
        optimize = bind(publisher, engine=engine, checked_result=qualified_result)
        args = (arm, original, output) if arm in ('b3', 'b4') else (original, output)
        return optimize(*args, **options)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--yosys', help='existing yowasp-yosys launcher, or set YOSYS')
    parser.add_argument('--build', type=Path, default=ROOT / 'build')
    parser.add_argument('--evidence', type=Path, default=ROOT / 'build/portable-verification')
    commands = parser.add_subparsers(dest='command', required=True)
    qualify = commands.add_parser('qualify')
    qualify.add_argument('--z3', help='also qualify this existing Z3 executable; overrides Z3')
    verify = commands.add_parser('verify')
    verify.add_argument('original', type=Path)
    verify.add_argument('candidate', type=Path)
    verify.add_argument('--timeout', type=int, default=10)
    optimize = commands.add_parser('optimize')
    optimize.add_argument('arm', choices=('b2', 'b3', 'b4', 'b5'))
    optimize.add_argument('original', type=Path)
    optimize.add_argument('output', type=Path)
    optimize.add_argument('--timeout', type=int, default=10)
    args = parser.parse_args()
    work = None
    try:
        args.evidence.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix='public-v1-', dir=args.evidence)).resolve()
        native = args.build / 'aigtool'
        launcher = existing_tool(args.yosys, 'yowasp-yosys', 'YOSYS')
        session = Session(work, native, launcher)
        z3 = (existing_tool(args.z3, 'z3', 'Z3')
              if args.command == 'qualify' and (args.z3 or os.environ.get('Z3')) else None)
        summary = session.qualify(z3)
        if args.command == 'qualify':
            result, status = summary, 0
        elif args.command == 'verify':
            result = session.verify(args.original, args.candidate, native=native, evidence=work,
                                    timeout=args.timeout)
            status = {'EQUIVALENT': 0, 'NON_EQUIVALENT': 1}.get(result['status'], 2)
        else:
            result = session.optimize(args.arm, args.original, args.output, build=args.build,
                                      evidence=work, timeout=args.timeout)
            status = 0 if result['status'] == 'PUBLISHED' else (1 if result['verification_status'] == 'NON_EQUIVALENT' else 2)
    except (Outcome, OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        result, status = dict(status='ERROR', reason=str(error)), 2
    print(json.dumps(dict(result, portable_profile=PROFILE, qualification_directory=str(work) if work else None),
                     sort_keys=True))
    return status


if __name__ == '__main__':
    sys.exit(main())
