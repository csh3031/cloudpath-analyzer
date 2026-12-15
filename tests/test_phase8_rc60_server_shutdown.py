"""Exercise normal shutdown and restart of the Analyzer CLI on Linux."""
import json
from pathlib import Path
import re
from signal import SIGINT, SIGTERM
import socket
import subprocess
import sys
from time import monotonic, sleep
from urllib.request import ProxyHandler, build_opener

import pytest


ROOT = Path(__file__).resolve().parents[1]


def test_server_binds_numeric_loopback_without_resolving_a_name(monkeypatch):
    from scripts.serve_cloudpath import create_server

    def unexpected_lookup(*args, **kwargs):
        pytest.fail('Analyzer must start without a system name lookup')

    for resolver in ('getfqdn', 'gethostbyaddr', 'getaddrinfo'):
        monkeypatch.setattr(socket, resolver, unexpected_lookup)

    with create_server(object(), 0) as server:
        assert server.server_name == '127.0.0.1'
        assert server.server_port > 0
        assert server.server_address == ('127.0.0.1', server.server_port)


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


def test_cli_reports_fixed_port_collision():
    with socket.socket() as holder:
        holder.bind(('127.0.0.1', 0))
        holder.listen()
        port = holder.getsockname()[1]
        result = subprocess.run(
            [sys.executable, '-B', '-m', 'scripts.serve_cloudpath', '--port', str(port)],
            cwd=ROOT, capture_output=True, text=True, timeout=10,
        )
    assert result.returncode == 1
    assert str(port) in result.stderr and '--port' in result.stderr
    assert 'http://localhost:' not in result.stdout
