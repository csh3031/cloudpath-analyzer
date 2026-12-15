"""Run a trusted calculation in a fresh Python script over private pipes."""
import json
import os
from pathlib import Path
import pickle
import subprocess
import sys


BOOT = b'CLOUDPATH_WORKER_BOOT\n'
READY = b'CLOUDPATH_WORKER_READY\n'
INPUT = b'CLOUDPATH_WORKER_INPUT\n'
PATH_LIMIT = 64 * 1024


class ScriptWorker:
    def __init__(self):
        command = [sys.executable, '-I', '-B', str(Path(__file__).resolve())]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL,
                                        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self.phase = 'process-created'

    @property
    def pid(self):
        return self.process.pid

    def is_alive(self):
        return self.process.poll() is None

    def kill(self):
        self.process.kill()

    def join(self):
        self.process.wait()

    def close(self):
        self.process.stdin.close()
        self.process.stdout.close()

    def _expect(self, stream, marker, phase):
        if stream.readline(len(marker) + 1) != marker:
            raise EOFError('Unexpected workspace worker handshake')
        self.phase = phase

    def exchange(self, request, result_limit):
        # Only the trusted parent supplies paths, callables and the serialized
        # app over this pipe. A browser request only contributes parsed JSON.
        paths = [os.path.abspath(path) for path in sys.path if isinstance(path, str)]
        header = json.dumps(paths).encode('ascii') + b'\n'
        if len(header) > PATH_LIMIT:
            raise ValueError('Workspace worker import paths exceed the limit')
        with self.process.stdin as writer, self.process.stdout as reader:
            self._expect(reader, BOOT, 'worker-booted')
            writer.write(header)
            writer.flush()
            self._expect(reader, READY, 'worker-ready')
            pickle.dump(request, writer, protocol=pickle.HIGHEST_PROTOCOL)
            writer.close()
            self._expect(reader, INPUT, 'worker-entered')
            result = reader.read(result_limit + 1)
            if len(result) > result_limit:
                raise ValueError('Workspace worker result exceeds the limit')
            return result


class _ResultStream:
    def __init__(self, stream):
        self.stream = stream

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stream.flush()

    def send_bytes(self, data):
        self.stream.write(data)


def main():
    # Reserve stdout for the protocol. A dependency's output must not be
    # mistaken for either a handshake or a calculation result.
    writer, reader = sys.stdout.buffer, sys.stdin.buffer
    sys.stdout = sys.stderr
    writer.write(BOOT)
    writer.flush()
    header = reader.readline(PATH_LIMIT + 1)
    if not header.endswith(b'\n') or len(header) > PATH_LIMIT:
        return 1
    paths = json.loads(header)
    if not isinstance(paths, list) or not all(isinstance(path, str) and os.path.isabs(path) for path in paths):
        return 1
    sys.path[:] = paths
    writer.write(READY)
    writer.flush()
    calculate, app, body, options = pickle.load(reader)
    writer.write(INPUT)
    writer.flush()
    calculate(_ResultStream(writer), app, body, **options)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
