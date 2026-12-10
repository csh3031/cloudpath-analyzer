"""Exercise normal shutdown and restart of the Analyzer CLI on Linux."""
import json
from pathlib import Path
import re
from signal import SIGINT, SIGTERM
import subprocess
import sys
from time import monotonic, sleep
from urllib.request import ProxyHandler, build_opener

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('signum', [SIGINT, SIGTERM])
def test_cli_stops_and_accepts_restart_on_same_port(tmp_path, signum):
    log = tmp_path / 'startup.log'
    client = build_opener(ProxyHandler({}))
    port = 0
    snapshots = []
    for _ in range(2):
        with log.open('w') as output:
            process = subprocess.Popen(
                [sys.executable, '-B', '-m', 'scripts.serve_cloudpath', '--port', str(port)],
                cwd=ROOT, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
            )
        try:
            deadline = monotonic() + 10
            while monotonic() < deadline and process.poll() is None:
                found = re.search(r'http://localhost:(\d+)/', log.read_text(encoding='utf-8'))
                if found:
                    break
                sleep(.05)
            else:
                pytest.fail('CLI failed to announce its loopback address')
            scanned = int(found.group(1))
            assert scanned > 0 and port in (0, scanned)
            port = scanned
            with client.open(f'http://127.0.0.1:{port}/api/context', timeout=3) as response:
                snapshots.append(json.load(response))
            process.send_signal(signum)
            assert process.wait(timeout=8) == 0
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    assert snapshots[0]['input_identity'] == snapshots[1]['input_identity']
    assert snapshots[0]['token'] != snapshots[1]['token']
