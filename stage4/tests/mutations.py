"""Compile actual optimizer mutations in isolation and exercise publication policy mutations."""
import difflib
import inspect
import os
from pathlib import Path
import shutil
import tempfile
from unittest.mock import patch

from equivalence import verify as engine
from equivalence.process import Run
from equivalence.qualification.fixtures import E, N
from stage4 import optimize as app
from verification.common import ROOT, json_file, load_json, require, sha
from .graphs import fixtures, stats
from .integration import audit, force_solver_deadline, stale_request, tamper_candidate

# Each source mutation has a single intended fault. A nonzero compiler exit fails the suite.
NATIVE = {
    'false-result': ('optimizer.cpp', 'replacement = false_literal;\n            ++result.rules[0]',
                     'replacement = true_literal;\n            ++result.rules[0]', 'r1', N),
    'true-result': ('optimizer.cpp', 'replacement = high;\n            ++result.rules[1]',
                    'replacement = high ^ 1u;\n            ++result.rules[1]', 'r2', N),
    'broad-idempotence': ('optimizer.cpp', 'else if (high == low)', 'else if (node_id(high) == node_id(low))', 'r4', N),
    'bad-complement': ('optimizer.cpp', 'else if ((high ^ low) == 1u)', 'else if ((high ^ low) == 2u)', 'irreducible', N),
    'lost-polarity': ('optimizer.cpp', 'mapping.at(node_id(source)) ^ (source & 1u)',
                      'mapping.at(node_id(source))', 'hand', N),
    'bad-output-remap': ('optimizer.cpp', 'result.outputs.push_back(remap(mapping, slot));\n    return result;\n}\n\n}  // namespace',
                         'result.outputs.push_back(remap(mapping, slot) ^ 1u);\n    return result;\n}\n\n}  // namespace',
                         'cascade', N),
    'bad-constant': ('optimizer.cpp', 'mapping.push_back(positive_literal(id));',
                     'mapping.push_back(id == 0 ? true_literal : positive_literal(id));', 'r1', N),
    'remove-shared': ('optimizer.cpp', '        if (!source_metrics.nodes.at(inputs + k + 1).reachable) {',
                      '        if (k == 0) { mapping.push_back(false_literal); continue; }\n'
                      '        if (!source_metrics.nodes.at(inputs + k + 1).reachable) {', 'shared', N),
    'remove-output': ('optimizer.cpp', 'remap(mapping, slot));\n    return result;\n}\n\n}  // namespace',
                      'remap(mapping, slot));\n    result.outputs.pop_back();\n    return result;\n}\n\n}  // namespace',
                      'hand', 'INTERFACE_MISMATCH'),
    'remove-unused-input': ('optimizer.cpp',
                            '    data << "aag " << inputs + gates.size() << \' \' << inputs << " 0 "',
                            '    const auto count = inputs - 1;\n'
                            '    data << "aag " << count + gates.size() << \' \' << count << " 0 "',
                            'unused', 'INTERFACE_MISMATCH'),
    'bad-cleanup-accounting': ('candidate.cpp', 'else ++original_dead_origins;',
                               'else original_dead_origins += 2;', 'shared', E),
    'bad-metrics': ('candidate.cpp', '<< stats.reachable_ands', '<< graph.gates().size()', 'shared', E),
    'boolean-in-b1': ('hashed_aig.cpp', '        const auto next = positive_literal',
                      '        if (key[1] == 1u && key[0] > positive_literal(inputs) && !(key[0] & 1u)) {\n'
                      '            mapping.push_back(key[0]); continue;\n        }\n'
                      '        const auto next = positive_literal', 'shared', E),
}


POLICY = {
    'wrong-source': (app.optimize, 'engine.verify(source, candidate, timeout=timeout',
                     'engine.verify(candidate, candidate, timeout=timeout', E, 'REJECTED'),
    'verification-bypass': (app.checked_result, '        raise Outcome(result[\'status\'], result[\'reason\'])',
                            '        return {}', 'UNKNOWN', 'PUBLISHED'),
    'accept-timeout': (app.checked_result, "    if result['status'] != 'EQUIVALENT':",
                       "    if result['status'] == 'TIMEOUT': return {}\n    if result['status'] != 'EQUIVALENT':",
                       'TIMEOUT', 'PUBLISHED'),
    'accept-stale': (app.checked_result, "result['request_id'] == challenge and result['config']",
                     "result['config']", E, 'PUBLISHED'),
    'allow-candidate-change': (app.optimize,
                               "            require(engine.read_operand(candidate) == candidate_bytes, 'candidate changed after verification')\n",
                               '', E, 'PUBLISHED'),
}


def edit(source, old, new, name, folder):
    require(source.count(old) == 1, 'mutation anchor drift: ' + name)
    mutated = source.replace(old, new)
    delta = ''.join(difflib.unified_diff(source.splitlines(keepends=True), mutated.splitlines(keepends=True),
                                         fromfile='production', tofile=name))
    (folder/'change.diff').write_text(delta)
    return mutated


def apply_native(path, old, new, label, folder):
    source = path.read_text()
    mutated = edit(source, old, new, label, folder)
    if label == 'remove-unused-input':
        mutated = edit(mutated, 'id <= inputs; ++id) data', 'id <= count; ++id) data', label, folder)
        # Preserve the complete two-site diff for the single truncation fault.
        (folder/'change.diff').write_text(''.join(difflib.unified_diff(
            source.splitlines(keepends=True), mutated.splitlines(keepends=True),
            fromfile='production', tofile=label)))
    return mutated


def native_mutations(folder, scratch, build):
    fixtures_by_name = fixtures()
    results = {}
    compiler = shutil.which(os.environ.get('CXX', 'c++'))
    require(compiler is not None, 'C++ compiler unavailable')
    compile_flags = ['-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', f'-I{ROOT / "src"}', f'-I{ROOT / "stage4"}']
    files = {p.name: p for p in (ROOT/'stage4/candidate.cpp', ROOT/'stage4/optimizer.cpp',
                                 ROOT/'src/hashed_aig.cpp', ROOT/'src/raw_circuit.cpp')}
    baseline = {name: sha(path) for name, path in files.items()}
    objects = {}
    for name, path in files.items():
        objects[name] = scratch/(name+'.o')
        proc = Run(folder).process('compile-base-'+name, [compiler, *compile_flags,
                                   '-c', path, '-o', objects[name]], 45)
        Run.clean(proc)
    for label, (target, old, new, fixture, expected) in NATIVE.items():
        case = folder/label
        case.mkdir()
        input_file, output = case/'original.aag', case/'output.aag'
        data = fixtures_by_name[fixture]
        input_file.write_bytes(data)
        sandbox = scratch/label
        sandbox.mkdir()
        source = sandbox/target
        source.write_text(apply_native(files[target], old, new, label, case))
        obj = sandbox/(target+'.o')
        (sandbox/'aigtool').symlink_to(build/'aigtool')
        run = Run(case)
        proc = run.process('compile', [compiler, *compile_flags, '-c', source, '-o', obj], 45)
        run.clean(proc)
        proc = run.process('link', [compiler, *(value if name != target else obj for name, value in objects.items()),
                                    '-o', sandbox/'aig-candidate'], 30)
        run.clean(proc)
        result = app.optimize(input_file, output, build=sandbox, evidence=case)
        json_file(case/'invocation.json', result)
        require(result['verification_status'] == expected, f'{label} wrong detection: {result}')
        require(input_file.read_bytes() == data, 'mutant modified input')
        row = dict(expected=expected, observed=result['verification_status'], mutation_sha256=sha(source),
                   source_sha256=baseline[target], app_status=result['status'])
        if expected == N:
            row.update(audit(result, N))
            require(result['status'] == 'REJECTED' and not output.exists(), label+' published faulty artifact')
        elif expected == 'INTERFACE_MISMATCH':
            verdict = load_json(Path(result['verification_evidence'])/'result.json')
            original, candidate = (verdict['operands'][name]['shape'] for name in engine.ARTIFACTS)
            dimension = 'inputs' if label == 'remove-unused-input' else 'outputs'
            require(original[dimension] == candidate[dimension] + 1 and result['status'] == 'REJECTED' and
                    not output.exists(), label+' wrong interface defect')
        else:
            row.update(audit(result, E, output))
            summary = result['metrics']
            if label == 'bad-cleanup-accounting':
                detected = summary['cleanup'] != dict(removed=3, dead_only_origins=2, newly_dead=1)
            elif label == 'bad-metrics':
                with tempfile.TemporaryDirectory(dir=sandbox) as tmp:
                    tmp = Path(tmp)
                    Run(tmp).clean(Run(tmp).process('pre', [sandbox/'aig-candidate', input_file, tmp/'pre.aag',
                                                            '--keep-dead'], 15))
                    detected = summary['b2_pre_cleanup'] != stats((tmp/'pre.aag').read_bytes())
            else:
                detected = summary['b1']['defined_ands'] != 9 or summary['b1']['output_depths'] != stats(data)['output_depths']
            require(detected, label+' escaped structural check')
            output.rename(case/'quarantined-mutant.aag')
        row['detected'] = True
        results[label] = row
        json_file(folder/'native.json', results)
    require({name: sha(path) for name, path in files.items()} == baseline, 'production source changed')
    return results


def policy_mutations(folder, build):
    results = {}
    for label, (function, old, new, expected, observed) in POLICY.items():
        case = folder/label
        case.mkdir()
        source = inspect.getsource(function)
        mutated = edit(source, old, new, label, case)
        scope = dict(function.__globals__)
        exec(compile(mutated, '<isolated policy mutant '+label+'>', 'exec'), scope)
        changed = scope[function.__name__]
        input_file, output = case/'original.aag', case/'output.aag'
        input_file.write_bytes(fixtures()['hand'])
        with patch.object(app, function.__name__, changed):
            if label == 'verification-bypass':
                with patch.object(engine, 'verify', return_value=dict(status='UNKNOWN', reason='injected')):
                    result = app.optimize(input_file, output, build=build, evidence=case)
            elif label == 'accept-timeout':
                with patch.object(Run, 'process', force_solver_deadline):
                    result = app.optimize(input_file, output, build=build, evidence=case)
            elif label == 'accept-stale':
                with patch.object(engine, 'verify', stale_request):
                    result = app.optimize(input_file, output, build=build, evidence=case)
            elif label == 'allow-candidate-change':
                with patch.object(engine, 'verify', tamper_candidate):
                    result = app.optimize(input_file, output, build=build, evidence=case)
            else:
                result = app.optimize(input_file, output, build=build, evidence=case)
        json_file(case/'invocation.json', result)
        require(result['verification_status'] == expected and result['status'] == observed, f'{label}: {result}')
        if label == 'wrong-source':
            require('operand identity mismatch: original.aag' in result['reason'] and not output.exists(),
                    'self-comparison mutant escaped artifact binding')
        else:
            require(output.exists(), label+' did not reach publication boundary')
            output.rename(case/'quarantined-mutant.aag')
        require(inspect.getsource(function) == source, 'production function changed')
        results[label] = dict(detected=True, verification_status=expected, mutant_publication=observed,
                              source_sha256=engine.digest(source.encode()), mutation_sha256=engine.digest(mutated.encode()))
        json_file(folder/'policy.json', results)
    return results


def mutants(folder, scratch, build):
    folder.mkdir()
    native = native_mutations(folder, scratch, build)
    policy = policy_mutations(folder, build)
    require(set(native) == set(NATIVE) and set(policy) == set(POLICY), 'mutation obligations missing')
    return {'native': native, 'policy': policy}
