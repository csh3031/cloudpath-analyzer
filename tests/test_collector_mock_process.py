import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest
from scripts import collector_mock_process as probe
from scripts.collector_plan import PlanError


def evidence():
    return {'schema': 'cloudpath-synthetic-child-v1', 'pid': 987654,
            'ppid': 123, 'checks': dict.fromkeys(probe._FLAGS, True), 'attempts': 1}


def encode(d):
    return json.dumps(d).encode()


def test_valid_report():
    result = probe._verify_child(encode(evidence()), 123)
    assert result['separate_child'] and result['actual_dispatch'] is False
    assert result['os_isolation'] == 'NOT_VERIFIED'
    assert result['security_measurements'] == 'NOT_PERFORMED'
    assert not {'pid', 'ppid'} & set(result)


@pytest.mark.parametrize('key,value', [('pid',123), ('pid',True), ('pid',0), ('ppid',124),
    ('attempts',True), ('attempts',2), ('schema','LIVE'), ('extra','SYNTHETIC')])
def test_bad_report(key,value):
    with pytest.raises(PlanError, match='MOCK_CHILD_EVIDENCE_REJECTED'):
        probe._verify_child(encode(evidence() | {key:value}), 123)


@pytest.mark.parametrize('flag', list(probe._FLAGS))
def test_false_check(flag):
    d=evidence(); d['checks'][flag]=False
    with pytest.raises(PlanError):
        probe._verify_child(encode(d),123)


@pytest.mark.parametrize('data', [b'', b'{' , b'{}', b'\xff', b' '*2049, b'{"pid":1,"pid":2}'])
def test_invalid_bytes(data):
    with pytest.raises(PlanError):
        probe._verify_child(data,123)


def test_environment_exact(monkeypatch):
    monkeypatch.setenv('AWS_ACCESS_KEY_ID','SYNTHETIC_CANARY')
    monkeypatch.setenv('PYTHONPATH','SYNTHETIC_CANARY')
    monkeypatch.setenv('HTTPS_PROXY','SYNTHETIC_CANARY')
    env=probe._environment('/synthetic')
    assert set(env)==probe._ENV_KEYS and 'SYNTHETIC_CANARY' not in str(env)


def test_actual_child(monkeypatch):
    monkeypatch.setenv('AWS_ACCESS_KEY_ID','SYNTHETIC_CANARY')
    monkeypatch.setenv('AWS_CONFIG_FILE','SYNTHETIC_CANARY')
    monkeypatch.setenv('PYTHONPATH','SYNTHETIC_CANARY')
    monkeypatch.setenv('HTTPS_PROXY','SYNTHETIC_CANARY')
    r=probe.run_process_probe()
    assert r['status']=='PROCESS_PROBE_PASS' and all(r['checks'].values())
    assert 'SYNTHETIC_CANARY' not in str(r)


@pytest.mark.parametrize('case,reason', [('timeout','MOCK_CHILD_TIMEOUT'),('os','MOCK_CHILD_OS_ERROR'),
    ('exit','MOCK_CHILD_FAILED'),('stderr','MOCK_CHILD_FAILED'),('invalid','MOCK_CHILD_EVIDENCE_REJECTED')])
def test_failure_cleanup(monkeypatch,case,reason):
    seen=[]
    def run(cmd,**kw):
        seen.append(Path(kw['cwd']))
        assert seen[-1].is_dir() and kw['env']==probe._environment(kw['cwd'])
        assert kw['stdin']==subprocess.DEVNULL and kw['close_fds'] and not kw['shell']
        assert cmd[1:4]==['-I','-S','-B'] and kw['timeout']==10
        if case=='timeout': raise subprocess.TimeoutExpired(cmd,10)
        if case=='os': raise OSError('SYNTHETIC_CANARY')
        return SimpleNamespace(returncode=1 if case=='exit' else 0,
                               stderr=b'SYNTHETIC_CANARY' if case=='stderr' else b'',stdout=b'{}')
    monkeypatch.setattr(probe.subprocess,'run',run)
    with pytest.raises(PlanError,match=reason) as error:
        probe.run_process_probe()
    assert 'SYNTHETIC_CANARY' not in str(error.value)
    assert len(seen)==1 and not seen[0].exists()


def test_root_guard(monkeypatch):
    monkeypatch.setattr(probe.os,'geteuid',lambda:0)
    with pytest.raises(PlanError,match='MOCK_PROCESS_NONROOT_LINUX_REQUIRED'):
        probe.run_process_probe()


def test_worker_rejects_extra_argument():
    worker=Path(probe.__file__).with_name('collector_mock_process_worker.py')
    p=subprocess.run([sys.executable,'-I','-S','-B',str(worker),'unexpected'],
                     stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
    assert p.returncode==2 and p.stdout==p.stderr==b''
