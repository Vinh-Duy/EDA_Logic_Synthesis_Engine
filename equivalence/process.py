"""Bounded POSIX subprocess capture for a single verification request."""
import base64
import os
from pathlib import Path
import selectors
import signal
import subprocess
import time

from verification.common import json_file, require

STREAM_LIMIT = 2 << 20


class Outcome(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def execute(argv, cwd, seconds, overrides=None):
    args = list(map(str, argv))
    env = {k: os.environ[k] for k in ('PATH', 'HOME', 'TMPDIR') if k in os.environ}
    env.update(LC_ALL='C', PYTHONDONTWRITEBYTECODE='1', **(overrides or {}))
    start = time.monotonic()
    deadline = start + seconds
    record = dict(argv=args, cwd=str(cwd), environment=env, deadline_s=seconds, exit=None, state='ERROR')
    buffers = {'stdout': bytearray(), 'stderr': bytearray()}
    proc = None
    try:
        proc = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        with selectors.DefaultSelector() as selector:
            for key in buffers:
                selector.register(getattr(proc, key), selectors.EVENT_READ, key)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(args, seconds)
                for key, _ in selector.select(remaining):
                    buf = buffers[key.data]
                    chunk = os.read(key.fd, min(65536, STREAM_LIMIT + 1 - len(buf)))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    buf.extend(chunk)
                    if len(buf) > STREAM_LIMIT:
                        raise ValueError(f'{key.data} exceeded {STREAM_LIMIT} bytes')
            proc.wait(timeout=max(0, deadline - time.monotonic()))
            record['state'] = 'EXITED'
    except subprocess.TimeoutExpired:
        record['state'] = 'TIMEOUT'
    except (ValueError, OSError) as exc:
        record['issue'] = str(exc)
    finally:
        if proc:
            if record['state'] != 'EXITED':
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            proc.stdout.close()
            proc.stderr.close()
            record['exit'] = proc.wait(timeout=5)
    for key, buf in buffers.items():
        data = bytes(buf[:STREAM_LIMIT])
        try:
            record[key] = data.decode('utf-8')
        except UnicodeDecodeError:
            record.update(state='ERROR', issue='invalid UTF-8 capture')
            record[key] = data.decode('utf-8', errors='replace')
            record[key + '_base64'] = base64.b64encode(data).decode('ascii')
    record['elapsed_s'] = round(time.monotonic() - start, 6)
    return record


class Run:
    def __init__(self, work):
        self.work = Path(work)

    def process(self, label, argv, seconds, env=None):
        path = self.work/(label+'.process.json')
        require(not path.exists(), 'repeated subprocess label')
        record = execute(argv, self.work, seconds, env)
        json_file(path, record)
        return record

    @staticmethod
    def clean(proc):
        if proc['state'] == 'TIMEOUT':
            raise Outcome('TIMEOUT', 'process wall deadline expired')
        require(proc['state'] == 'EXITED' and proc['exit'] == 0 and not proc['stderr'],
                'process startup, exit, diagnostics or capture failure')
