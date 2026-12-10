"""Check the offline Docker relay only accepts the expected container profile."""
import json
from pathlib import Path
import sys
from threading import Thread
from urllib.request import ProxyHandler, build_opener

import pytest

from scripts import docker_loopback as relay


@pytest.mark.parametrize('change', [None, 'network', 'ports', 'user', 'mount', 'project'])
def test_relay_requires_dedicated_container(monkeypatch, change):
    project = 'cloudpath-qa-test'
    identifier = 'a' * 64
    host = {'NetworkMode':'none', 'ReadonlyRootfs':True, 'CapDrop':['ALL'], 'Privileged':False,
            'Binds':None, 'PortBindings':{}, 'SecurityOpt':['no-new-privileges:true']}
    labels = {'com.docker.compose.project':project, 'com.docker.compose.service':'analyzer'}
    config = {'State':{'Running':True}, 'Config':{'Labels':labels,'User':'10001:10001'},
              'HostConfig':host,'Mounts':[]}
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
    def docker(command, **_):
        return identifier if command[1]=='compose' else json.dumps([config])
    monkeypatch.setattr(relay.subprocess,'check_output',docker)
    if change:
        with pytest.raises(ValueError):
            relay.container_id(project,Path('compose.yaml'))
    else:
        assert relay.container_id(project,Path('compose.yaml')) == identifier


def test_relay_serves_loopback_request_and_response(monkeypatch):
    assert relay.ADDRESS == ('127.0.0.1',18080)
    monkeypatch.setattr(relay, 'ADDRESS', ('127.0.0.1',0))
    with relay.LocalRelay('a'*64) as server:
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
