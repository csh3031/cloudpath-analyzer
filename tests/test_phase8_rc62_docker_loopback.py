"""Check the offline Docker relay only accepts the expected container profile."""
import json
from pathlib import Path
import socket
import sys
from threading import Thread
from urllib.request import ProxyHandler, build_opener

import pytest

from scripts import docker_loopback as relay


@pytest.mark.parametrize('change', [None, 'network', 'ports', 'user', 'mount', 'project',
                                   'configured_port', 'temporary_port', 'invalid_port', 'other_command'])
def test_relay_requires_dedicated_container(monkeypatch, change):
    project = 'cloudpath-qa-test'
    identifier = 'a' * 64
    host = {'NetworkMode':'none', 'ReadonlyRootfs':True, 'CapDrop':['ALL'], 'Privileged':False,
            'Binds':None, 'PortBindings':{}, 'SecurityOpt':['no-new-privileges:true']}
    labels = {'com.docker.compose.project':project, 'com.docker.compose.service':'analyzer'}
    config = {'State':{'Running':True}, 'Config':{'Labels':labels,'User':'10001:10001'},
              'HostConfig':host,'Mounts':[], 'Path':relay.PYTHON,
              'Args':['scripts/serve_cloudpath.py', '--port', '18080']}
    if change == 'network':
        host['NetworkMode'] = 'bridge'
    elif change == 'ports':
        host['PortBindings'] = {'18080/tcp':[{'HostPort':'18080'}]}
    elif change == 'user':
        config['Config']['User'] = '0:0'
    elif change == 'mount':
        config['Mounts'] = [{}]
    elif change == 'project':
        labels['com.docker.compose.project'] = 'other'
    elif change == 'configured_port':
        config['Args'][-1] = '18110'
    elif change == 'temporary_port':
        config['Args'][-1] = '0'
    elif change == 'invalid_port':
        config['Args'][-1] = '65536'
    elif change == 'other_command':
        config['Args'][0] = 'another_script.py'
    def docker(command, **_):
        return identifier if command[1]=='compose' else json.dumps([config])
    monkeypatch.setattr(relay.subprocess,'check_output',docker)
    if change and change != 'configured_port':
        with pytest.raises(ValueError):
            relay.analyzer_container(project,Path('compose.yaml'))
    else:
        assert relay.analyzer_container(project,Path('compose.yaml')) == (identifier, int(config['Args'][-1]))


def test_relay_serves_loopback_request_and_response():
    with relay.LocalRelay('a'*64, 0) as server:
        assert server.server_address[0] == '127.0.0.1'
        server.command = [sys.executable,'-c',
            'import sys; assert sys.stdin.buffer.readline()==b"GET / HTTP/1.1\\r\\n"; '
            'sys.stdout.buffer.write(b"HTTP/1.0 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nOK")']
        worker = Thread(target=server.serve_forever,daemon=True)
        worker.start()
        try:
            client = build_opener(ProxyHandler({}))
            with client.open(f'http://127.0.0.1:{server.server_address[1]}/',timeout=5) as response:
                assert response.read()==b'OK'
        finally:
            server.shutdown()
            worker.join(timeout=3)


def test_relay_cli_reports_fixed_port_collision(monkeypatch, tmp_path, capsys):
    compose = tmp_path / 'compose.yaml'
    compose.touch()
    with socket.socket() as holder:
        holder.bind(('127.0.0.1', 0))
        holder.listen()
        port = holder.getsockname()[1]
        monkeypatch.setattr(relay, 'analyzer_container', lambda *_: ('a' * 64, port))
        monkeypatch.setattr(sys, 'argv', ['docker_loopback.py', '--compose', str(compose)])
        with pytest.raises(SystemExit) as result:
            relay.main()
        assert result.value.code == 1
    captured = capsys.readouterr()
    assert str(port) in captured.err and 'CLOUDPATH_PORT' in captured.err
    assert captured.out == ''
