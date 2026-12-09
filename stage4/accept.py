"""Execute Stage 4 acceptance from a fresh run directory using existing local tools."""
import argparse
from collections import Counter
from pathlib import Path
import sys
import tempfile
import time
from uuid import uuid4

from equivalence import verify as engine
from equivalence.process import Run
from equivalence.qualification.accept import review_terminals
from equivalence.qualification.fixtures import N, Pair
from equivalence.qualification.suite import audit_primary
from verification.common import ROOT, json_file, require, sha, verify_manifest
from .tests.graphs import graph_cases
from .tests.integration import MANDATORY, controls, verified_cases, witness
from .tests.mutations import mutants

FROZEN = {
    'docs/stage0/SHA256SUMS': ('b3b4e813c8158b6682159033950fbf899a50f26a40ed177dafb8178a580daaf1', 38),
    'docs/stage1/SHA256SUMS': ('c7d9728728c4aa12be188b9dea9465663582b61173f0385997b9fca6e57c5292', 228),
    'docs/stage2/SHA256SUMS': ('a68c06c5ab9d31355b9b038d18183d3bbfe8098e7e5b5bf618cd1a1857e65777', 142),
    'docs/stage3/SHA256SUMS': ('c20ff34b5b66f8fa81578608ce4f6458cb2e04673f86c59bc9f977f6c6ef16a6', 34),
    'verification/stage2/inputs.sha256': ('a4c4db2ae995fee38ef48ebd64ae116ced8002fc45c7089fcef2a92449f073ca', 25),
    'docs/stage3/verification-inputs.sha256': ('df07adde2eb65d3c7c61c9f27d39e5468b50e05ddd083a3a3d35fc662a6f64a8', 11),
}
GATES = ('predecessor-integrity', 'predecessor-live', 'native', 'asan-ubsan', 'production-and-oracles',
         'publication-failures', 'mutations', 'final-integrity')


def frozen():
    inventory = {}
    for name, (digest, count) in FROZEN.items():
        path = ROOT/name
        require(sha(path) == digest, 'pinned manifest changed: ' + name)
        files = verify_manifest(path, path.parent if path.name == 'SHA256SUMS' else ROOT, count)
        inventory[name] = dict(sha256=digest, entries=len(files))
    for stage, count in (('stage1', 210), ('stage2', 116)):
        folder = ROOT/'docs'/stage/'evidence/run'
        require(len(verify_manifest(folder/'SHA256SUMS', folder, count)) == count, 'nested evidence changed')
    return inventory


def sources():
    files = [ROOT/'Makefile.stage4', *(ROOT/'stage4').rglob('*.py'),
             *(ROOT/'stage4').rglob('*.hpp'), *(ROOT/'stage4').rglob('*.cpp')]
    return {path.relative_to(ROOT).as_posix(): sha(path) for path in sorted(files)}


def acceptance(out):
    started = time.monotonic()
    gates = dict.fromkeys(GATES, 'NOT_RUN')
    run = Run(out)
    json_file(out/'gates.json', gates)

    def gate(name, check):
        print(name, flush=True)
        try:
            result = check()
        except Exception as error:
            gates[name] = 'FAIL'
            json_file(out/'gates.json', gates)
            json_file(out/'failure.json', dict(gate=name, reason=str(error)))
            raise
        gates[name] = 'PASS'
        json_file(out/'gates.json', gates)
        return result

    def process(name, cmd, deadline):
        record = run.process(name, cmd, deadline, {'PYTHONPATH': str(ROOT)})
        run.clean(record)
        return record

    def inspect_predecessors():
        baseline = frozen()
        process('stage3-package', [sys.executable, '-B', '-m', 'equivalence.qualification.package'], 90)
        terminal = review_terminals(ROOT/'docs/stage2/evidence/run',
            lambda name: (ROOT/'docs/stage1/evidence/run'/name).read_bytes(),
            ROOT/'docs/stage0/evidence/private-host')
        require(len(terminal) == 43, 'historical terminal audit incomplete')
        json_file(out/'historical-terminals.json', terminal)
        json_file(out/'predecessor-inventory.json', baseline)
        json_file(out/'sources.json', new_sources)
        return baseline

    new_sources = sources()
    baseline = gate('predecessor-integrity', inspect_predecessors)
    with tempfile.TemporaryDirectory(prefix='stage4-build-', dir=out) as scratch_name:
        scratch = Path(scratch_name)
        build = scratch/'bin'
        command = ['make', '-C', ROOT, '-f', 'Makefile.stage4', f'BUILD={build}', '-j2']

        def predecessor():
            process('build-and-predecessor-native', [*command, 'stage4', 'test', 'test-stage2'], 180)
            process('build-and-predecessor-san', [*command, 'stage4-sanitize', 'sanitize', 'sanitize-stage2'], 240)
            folder = ROOT/'docs/stage0/feasibility'
            original, fault = folder/'original.aag', folder/'fault.aag'
            challenge = uuid4().hex
            result = engine.verify(original, fault, native=build/'aigtool', evidence=out, challenge=challenge)
            left, right = original.read_bytes(), fault.read_bytes()
            audit_primary(result, Path(result['evidence']), Pair(left, right, N, (2,), '111'), challenge)
            json_file(out/'predecessor-replay.json', witness(left, right, result))
            verifier = build/'aigtool'
            build_ids = {p.name: sha(p) for p in build.iterdir() if p.is_file()}
            json_file(out/'build-identities.json', build_ids)
            require(all(name in build_ids for name in ('aigtool', 'aigtool-san', 'aig-candidate', 'aig-candidate-san')),
                    'missing native or sanitizer executable')
            process('compiler-version', ['c++', '--version'], 10)
            process('python-version', [sys.executable, '--version'], 10)
            process('make-version', ['make', '--version'], 10)
            return verifier

        verifier = gate('predecessor-live', predecessor)

        def graphs_for(mode, builder, native):
            rows = graph_cases(out/mode, builder, native)
            json_file(out/(mode+'.json'), rows)
            return rows

        native = gate('native', lambda: graphs_for('native', build/'aig-candidate', verifier))

        def sanitizer():
            rows = graphs_for('sanitizer', build/'aig-candidate-san', build/'aigtool-san')
            san_build = scratch/'san'
            san_build.mkdir()
            for name in ('aig-candidate', 'aigtool'):
                (san_build/name).symlink_to(build/(name+'-san'))
            external = verified_cases(out/'sanitizer-publication', out/'sanitizer', san_build,
                                      mandatory=('hand', 'shared', 'cascade', 'irreducible'))
            require(rows == native, 'sanitizer graph evidence differs from native')
            return rows, external

        san, san_external = gate('asan-ubsan', sanitizer)
        external = gate('production-and-oracles', lambda: verified_cases(out/'external', out/'native', build))
        failures = gate('publication-failures', lambda: controls(out/'controls', build))
        changes = gate('mutations', lambda: mutants(out/'mutations', scratch, build))

    def final():
        require(frozen() == baseline and sources() == new_sources, 'input identities changed in flight')
        require(set(external) == set(MANDATORY) | {'shared-cleanup'} and
                all(r['status'] == 'EQUIVALENT' for r in external.values()), 'missing mandatory external result')
        require(all(row['detected'] for group in changes.values() for row in group.values()), 'undetected mutant')
        process('stage3-package-final', [sys.executable, '-B', '-m', 'equivalence.qualification.package'], 90)

    gate('final-integrity', final)
    report = dict(gates=gates, native_graphs=len(native), sanitizer_graphs=len(san), native_external=len(external),
                  sanitizer_external=len(san_external), comparisons=sum(r['outputs'] for r in external.values()),
                  sanitizer_comparisons=sum(r['outputs'] for r in san_external.values()),
                  z3_cases=sum('z3' in r for r in external.values()),
                  sanitizer_z3_cases=sum('z3' in r for r in san_external.values()),
                  exhaustive_random_seed_count=32,
                  exhaustive_graph_pairs=sum(len(r['truth']) for r in native.values()),
                  exhaustive_graph_rows=sum(x['rows'] for r in native.values() for x in r['truth'].values()),
                  controls=len(failures), mutations={k: dict(Counter(r.get('observed', 'policy') for r in v.values()))
                                                     for k, v in changes.items()},
                  scalar_replays=sum('witness' in row for row in changes['native'].values())+2,
                  elapsed_s=round(time.monotonic()-started, 3))
    require(gates == dict.fromkeys(GATES, 'PASS'), 'required acceptance gate skipped')
    json_file(out/'summary.json', report)
    paths = sorted(p for p in out.rglob('*') if p.is_file())
    (out/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.relative_to(out)}\n' for p in paths))
    verify_manifest(out/'SHA256SUMS', out, len(paths))
    print(report, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=ROOT/'build')
    opts = parser.parse_args()
    opts.evidence.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='stage4-accept-', dir=opts.evidence)).resolve()
    print(folder, flush=True)
    acceptance(folder)


if __name__ == '__main__':
    main()
