"""Bounded subprocesses and evidence helpers for local qualification."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests' / 'fixtures'
OLD = ROOT / 'docs' / 'stage0' / 'feasibility'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    with path.open('rb') as file:
        digest = hashlib.sha256()
        for chunk in iter(lambda: file.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def json_file(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def load_json(path):
    def unique(pairs):
        lookup = dict(pairs)
        require(len(lookup) == len(pairs), 'duplicate JSON keys')
        return lookup
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique)


def resolve_tool(setting, names):
    override = os.environ.get(setting)
    local = Path.home() / 'Library' / 'Python' / '3.10' / 'bin'
    options = (override,) if override else (*names, *(str(local / name) for name in names))
    for option in options:
        path = shutil.which(option)
        if path:
            return str(Path(path).resolve())
    raise ValueError(f'no existing {setting} executable found')


def run(argv, cwd, timeout, **environment):
    argv = list(map(str, argv))
    start = time.monotonic()
    result = dict(argv=argv, cwd=str(cwd), environment=environment,
                  deadline_s=timeout, exit=None, stdout='', stderr='')
    try:
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            with subprocess.Popen(argv, cwd=cwd, env=dict(os.environ, LC_ALL='C', **environment),
                                  stdout=out, stderr=err, start_new_session=True) as proc:
                try:
                    result.update(state='EXITED', exit=proc.wait(timeout=timeout))
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    result.update(state='TIMEOUT', exit=proc.wait(timeout=5))
            for key, handle in (('stdout', out), ('stderr', err)):
                handle.seek(0)
                data = handle.read((1 << 20) + 1)
                if len(data) > 1 << 20:
                    result.update(state='ERROR', capture_issue='process transcript exceeded 1 MiB per stream')
                result[key] = data[:1 << 20].decode(errors='replace')
    except (OSError, subprocess.TimeoutExpired) as error:
        result.update(state='ERROR', stderr=str(error))
    result['elapsed_s'] = round(time.monotonic() - start, 4)
    return result


def healthy(result):
    return result['state'] == 'EXITED' and result['exit'] == 0 and not result.get('capture_issue')


def verify_manifest(path, base, expected_count=None):
    rows = path.read_text(encoding='ascii').splitlines()
    seen = set()
    for row in rows:
        digest, relative = row.split('  ', 1)
        file = (base / relative).resolve()
        require(file.is_relative_to(base.resolve()) and file not in seen, f'invalid manifest path {relative}')
        seen.add(file)
        require(file.is_file() and sha(file) == digest, f'missing or changed artifact {relative}')
    require(bool(seen) and (expected_count is None or len(seen) == expected_count),
            f'unexpected manifest size: {len(seen)}')
    return sorted(seen)
