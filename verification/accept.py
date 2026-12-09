"""Run all Stage 1 gates from fresh build and evidence paths."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from common import FIXTURES, OLD, ROOT, healthy, json_file, load_json, require, resolve_tool, run, sha, verify_manifest
from qualify import UNSAT, qualify

HERE = Path(__file__).resolve().parent
STAGE0 = OLD.parent
PLAN = HERE / 'acceptance-plan.json'


def timeline(out, plan):
    state = {gate: 'NOT_RUN' for gate in plan}
    json_file(out / 'gates.json', state)
    return state


def predecessor_integrity():
    checked = verify_manifest(STAGE0 / 'SHA256SUMS', STAGE0, 38)
    package = [file for file in STAGE0.rglob('*') if file.is_file()]
    require(set(checked) | {STAGE0 / 'SHA256SUMS'} == set(package), 'unexpected predecessor artifact set')
    return {'files': len(checked), 'manifest_sha256': sha(STAGE0 / 'SHA256SUMS')}


def snapshot():
    paths = [ROOT / 'Makefile', *(ROOT / 'src').glob('*'), *(ROOT / 'tests').glob('*.cpp'),
             *(ROOT / 'tests').glob('*.py'), *FIXTURES.glob('*'), *HERE.glob('*.py'),
             PLAN, HERE / 'fixtures.sha256']
    return {str(p.relative_to(ROOT)): sha(p) for p in sorted(paths)}


def execute(out, label, argv, timeout=120, cwd=ROOT, **environment):
    result = run(argv, cwd, timeout, **environment)
    json_file(out / (label + '.json'), result)
    require(healthy(result), f'{label}: {result["state"]}, exit {result["exit"]}, see {out}')
    return result


def tool_identity(options, out, yosys, z3):
    executables = {'compiler': shutil.which(options.cxx), 'python': shutil.which(options.python),
                   'make': shutil.which(options.make), 'yosys': yosys, 'z3': z3}
    require(all(executables.values()), 'mandatory native tool missing')
    paths = {key: Path(path) for key, path in executables.items()}
    yosys_path = paths['yosys']
    if 'yowasp' in yosys_path.name:
        local_site = Path.home() / 'Library/Python/3.10/lib/python/site-packages/yowasp_yosys/yosys.wasm'
        module = Path(os.environ.get('YOWASP_WASM', local_site))
        cache_default = Path.home() / 'Library/Caches/YoWASP'
        cache_root = Path(os.environ.get('YOWASP_CACHE_DIR', cache_default)) / 'yowasp_yosys/yosys.wasm'
        caches = [file for file in cache_root.glob('*') if file.is_file()]
        require(module.is_file() and caches, 'YoWASP requires an existing module and warm cache')
        paths['yosys_wasm'] = module
        paths.update({f'yosys_cache/{p.name}': p for p in sorted(caches)})
    before = {key: {'path': str(path), 'bytes': path.stat().st_size, 'sha256': sha(path)}
              for key, path in paths.items()}
    previous = {row['path']: row['sha256'] for row in map(json.loads, (STAGE0 / 'evidence/private-host/inventory.jsonl')
                                                                       .read_text().splitlines())
                if 'path' in row and 'sha256' in row}
    for entry in before.values():
        entry['matches_predecessor_at_path'] = (before_hash == entry['sha256'] if
                                               (before_hash := previous.get(entry['path'])) else None)
    json_file(out / 'tool-identities.json', before)
    return before


def stage0(options, out, yosys, z3):
    qualification = out / 'stage0-rerun.jsonl'
    mapping = out / 'stage0-port-rerun.jsonl'
    with tempfile.TemporaryDirectory(prefix='eda-stage0-accept-') as scratch:
        env = dict(YOSYS=yosys, Z3=z3, CXX=options.cxx, TMPDIR=scratch)
        execute(out, 'stage0-driver', [options.python, '-I', '-B', OLD/'qualify.py', qualification], 180, **env)
        execute(out, 'stage0-port-driver', [options.python, '-I', '-B', OLD/'port_mutations.py', mapping], 70, **env)
        historical_ports = STAGE0 / 'evidence/private-host/ports-and-readback-02.jsonl'
        records = [json.loads(line) for line in historical_ports.read_text().splitlines()]
        work = Path(scratch).resolve()
        wasm = 'yowasp' in Path(yosys).name
        prefix = '/probe/' if wasm else ''
        for case in ('aliases', 'constants'):
            for suffix in ('.aag', '.v'):
                name = case + suffix
                entry, = [item for item in records if item.get('file') == name]
                (work / name).write_bytes(entry['content'].encode('ascii'))
            cmd = (f'read_aiger -module_name gold {prefix}{case}.aag; read_verilog {prefix}{case}.v; '
                   'miter -equiv -flatten gold candidate cmp; hierarchy -top cmp; check -assert; '
                   'sat -timeout 5 -set trigger 1 cmp')
            process = execute(out, 'stage0-'+case, [yosys, '-Q', '-T', '-p', cmd], 25, cwd=work,
                              **({'YOWASP_MOUNT': f'/probe={work}'} if wasm else {}))
            require(not process['stderr'] and process['stdout'].splitlines().count(UNSAT) == 1 and
                    'Warning:' not in process['stdout'], f'Stage 0 {case} control changed')

    records = [json.loads(line) for line in qualification.read_text().splitlines()]
    summary, = [row for row in records if row.get('kind') == 'summary']
    needed = {'cxx17','python-truth-table','deadline','missing-process','z3-unsat','z3-replay',
              'z3-invalid-is-error','yosys-equivalent','yosys-fault','yosys-cross-format','sanitizers'}
    require(all(summary['checks'].get(k) is True for k in needed), 'Stage 0 probe coverage incomplete')
    observed = {row['label']: row for row in records if row.get('kind') == 'process'}
    old = [json.loads(line) for line in (STAGE0/'evidence/private-host/qualification-01.jsonl').read_text().splitlines()]
    previous = {row['label']: row for row in old if row.get('kind') == 'process'}
    repeat = ('compiler', 'python', 'make', 'yosys-version', 'z3-version',
              'z3-positive', 'z3-negative', 'z3-replay', 'yosys-replay', 'forced-deadline', 'missing-process')
    differences = {}
    for label in repeat:
        original, current = previous[label], observed[label]
        if any(original[field] != current[field] for field in ('stdout', 'exit', 'state')):
            differences[label] = {k: {'stage0': original[k], 'current': current[k]} for k in ('stdout', 'exit', 'state')}
    json_file(out / 'stage0-comparison.json', {'repeated_identities_and_results': repeat, 'differences': differences})
    for name in ('yosys-replay', 'z3-replay'):
        require(observed[name]['stdout'] == previous[name]['stdout'] and observed[name]['exit'] == 0,
                f'{name} changed from independently replayed predecessor vector')
    mutants = [json.loads(line) for line in mapping.read_text().splitlines()]
    replays = [event for event in mutants if event.get('classification') == 'NON_EQUIVALENT']
    require({(item['label'], tuple(item['differing_outputs'])) for item in replays} ==
            {('swap-inputs-replay', (0, 1)), ('swap-outputs-replay', (0, 1))}, 'Stage 0 port mutations changed')


def check_test_results(stdout, expected):
    actual = {}
    for line in stdout.splitlines():
        if not line.startswith('{"group"') and not line.startswith('{"checks"'):
            continue  # Make echoes compilation and test commands alongside JSON result rows.
        row = json.loads(line)
        group = row['group']
        items = [check['name'] for check in row['checks']]
        require(group not in actual and len(set(items)) == len(items), f'duplicate test results for {group}')
        actual[group] = sorted(items)
    require(actual == {group: sorted(names) for group, names in expected.items()}, 'missing or unexpected named tests')


def oracle_evidence(directory, result, expected):
    require({label: row['actual'] for label, row in result.items()} == expected, 'oracle outcome plan mismatch')
    require(load_json(directory / 'results.json') == result, 'missing or stale oracle results')
    for label, row in result.items():
        if 'hashes' not in row:
            continue
        work = directory / label
        require(load_json(work/'inputs.json')['sha256'] == row['hashes'], f'{label}: inconsistent operand manifest')
        for name, digest in row['hashes'].items():
            require(sha(work/name) == digest, f'{label}: missing or mutated operand')
        if row['actual'] in ('EQUIVALENT', 'NON_EQUIVALENT'):
            require(healthy(load_json(work/'process.json')) and
                    sha(work/'import.json') == row['imported_sha256'] and
                    sha(work/'miter.json') == row['miter_sha256'], f'{label}: missing or changed oracle evidence')
        if row['actual'] == 'NON_EQUIVALENT':
            require(sha(work/'model.json') == row['replay']['model_sha256'], f'{label}: missing witness')


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument('--make', default='make')
    arg.add_argument('--build', type=Path, default=Path('build'))
    arg.add_argument('--cxx', default='c++')
    arg.add_argument('--python', default=sys.executable)
    opts = arg.parse_args()
    parent = opts.build.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='accept-', dir=parent))
    print(f'Stage 1 evidence directory {out}', flush=True)
    plan = load_json(PLAN)
    state = timeline(out, plan['gates'])

    def gate(name, task):
        try:
            value = task()
        except Exception as error:
            state[name] = 'FAIL'
            json_file(out / 'gates.json', state)
            json_file(out / 'failure.json', {'gate': name, 'error': str(error)})
            raise
        state[name] = 'PASS'
        json_file(out / 'gates.json', state)
        return value

    def integrity_start():
        initial = predecessor_integrity()
        require(set(verify_manifest(HERE/'fixtures.sha256', ROOT, 6)) == set(FIXTURES.glob('*')),
                'fixture coverage changed')
        json_file(out/'source-and-fixture-hashes.json', snapshot())
        json_file(out/'predecessor-integrity-before.json', initial)
        return initial

    original = gate('integrity-before', integrity_start)

    def find_tools():
        yosys = resolve_tool('YOSYS', ('yosys', 'yowasp-yosys'))
        z3 = resolve_tool('Z3', ('z3',))
        return yosys, z3, tool_identity(opts, out, yosys, z3)

    yosys, z3, tools = gate('existing-tool-identities', find_tools)
    gate('stage0-controls', lambda: stage0(opts, out, yosys, z3))
    fresh = out/'native'
    make = [opts.make, '--no-print-directory', f'BUILD={fresh}', f'CXX={opts.cxx}', f'PYTHON={opts.python}']

    def native():
        log = execute(out, 'native-tests', [*make, 'build', 'test'], 180)
        check_test_results(log['stdout'], plan['tests'])

    gate('native', native)

    def sanitize():
        log = execute(out, 'sanitizer-tests', [*make, 'sanitize'], 220,
                      ASAN_OPTIONS='halt_on_error=1:abort_on_error=1', UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
        check_test_results(log['stdout'], plan['tests'])

    gate('asan-and-ubsan', sanitize)

    def external():
        target = out/'oracle'
        target.mkdir()
        result = qualify(fresh/'aigtool', target, yosys)
        oracle_evidence(target, result, plan['oracle'])

    gate('external', external)

    def integrity_end():
        final = predecessor_integrity()
        require(final == original, 'predecessor manifest changed')
        require(snapshot() == load_json(out/'source-and-fixture-hashes.json'), 'sources or fixtures changed in flight')
        require(all(sha(Path(t['path'])) == t['sha256'] for t in tools.values()), 'tool identity changed in flight')
        json_file(out/'predecessor-integrity-after.json', final)

    gate('integrity-after', integrity_end)
    require(all(value == 'PASS' for value in state.values()), 'a required gate was not completed')
    artifacts = sorted(file for file in out.rglob('*') if file.is_file() and not file.is_relative_to(fresh))
    manifest = out / 'SHA256SUMS'
    manifest.write_text(''.join(f'{sha(file)}  {file.relative_to(out)}\n' for file in artifacts), encoding='ascii')
    verify_manifest(manifest, out, len(artifacts))
    print(f'{len(state)} gates completed and {len(artifacts)} evidence entries verified')


if __name__ == '__main__':
    main()
