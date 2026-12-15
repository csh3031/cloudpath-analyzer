"""The Docker benchmark is staged and attests the measured source and OS boundaries."""
from hashlib import sha256
import json
from pathlib import Path

import pytest

from scripts import phase8_local_performance as bench
from scripts.stage_docker_context import runtime_file


def test_bench_is_staged_as_verified_runtime_source():
    assert runtime_file('scripts/phase8_local_performance.py')
    assert not runtime_file('tests/test_phase8_rc66_docker_performance.py')
    assert not runtime_file('scripts/phase8_local_performance.py.bak')


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    files = {}
    for path in ('scripts/phase8_local_performance.py', 'scripts/serve_cloudpath.py',
                 'samples/terraform/session_demo.tf'):
        target = tmp_path/path
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text(path)
        files[path] = sha256(target.read_bytes()).hexdigest()
    recorded = {'files':files, 'source_manifest_sha256':'f'*64}
    reads = {
        '/usr/share/cloudpath/runtime-source.json': json.dumps(recorded),
        '/proc/self/status': 'CapEff:\t0000000000000000\nNoNewPrivs:\t1\n',
        '/proc/self/mountinfo': '29 23 0:25 / / ro,relatime - overlay overlay rw\n',
    }
    sys_values = dict(uid=10001, gid=10001, interfaces=['lo'])
    original = Path.read_text

    def read(path, *args, **kwargs):
        if str(path) in reads:
            return reads[str(path)]
        return original(path, *args, **kwargs)

    monkeypatch.setattr(bench,'ROOT',tmp_path)
    monkeypatch.setattr(bench.os,'getuid',lambda: sys_values['uid'])
    monkeypatch.setattr(bench.os,'getgid',lambda: sys_values['gid'])
    monkeypatch.setattr(bench.os,'listdir',lambda path: sys_values['interfaces'])
    monkeypatch.setattr(Path,'read_text',read)
    monkeypatch.setattr(Path,'read_bytes',lambda path: read(path).encode())
    return reads, sys_values, recorded


def test_evidence_attests_runtime_source_and_boundary(runtime):
    reads, _, _ = runtime
    assert bench.inspect_docker_runtime() == {
        'uid':10001,'gid':10001,'interfaces':['lo'],'readonly_root':True,
        'capabilities_effective':0,'no_new_privileges':True,
        'runtime_source_sha256':sha256(reads['/usr/share/cloudpath/runtime-source.json'].encode()).hexdigest(),
        'source_manifest_sha256':'f'*64,
    }


@pytest.mark.parametrize('case,message', [
    ('uid','UID/GID'), ('interfaces','loopback'), ('capability','권한 제한'),
    ('privilege','권한 제한'), ('readonly','읽기 전용'), ('digest','지문'),
])
def test_evidence_rejects_unverified_runtime(runtime, case, message):
    reads, sys_values, recorded = runtime
    if case == 'uid':
        sys_values['uid'] = 0
    elif case == 'interfaces':
        sys_values['interfaces'] = ['lo','eth0']
    elif case == 'capability':
        reads['/proc/self/status'] = reads['/proc/self/status'].replace('0000','0001')
    elif case == 'privilege':
        reads['/proc/self/status'] = reads['/proc/self/status'].replace('Privs:\t1','Privs:\t0')
    elif case == 'readonly':
        reads['/proc/self/mountinfo'] = reads['/proc/self/mountinfo'].replace('ro,relatime','rw,relatime')
    else:
        recorded['files']['scripts/phase8_local_performance.py']='0'*64
        reads['/usr/share/cloudpath/runtime-source.json']=json.dumps(recorded)
    with pytest.raises(RuntimeError,match=message):
        bench.inspect_docker_runtime()
