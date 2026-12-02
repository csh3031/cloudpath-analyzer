import json
import subprocess
import sys
import pytest
from scripts import collector_combined_boundary_probe as p


def record(isolated):
    return {'status':'OBSERVED','abi':7 if isolated else None,'checks':dict(p.files.RESTRICTED if isolated else p.files.CONTROL)}


@pytest.mark.parametrize('isolated',[False,True])
def test_expected(isolated):
    assert p._file_evidence(json.dumps(record(isolated)).encode(),isolated)==(7 if isolated else None)


@pytest.mark.parametrize('case',['wrong_abi','bool_abi','outside_allowed','inside_denied','wrong_status','extra','missing'])
def test_evidence_reject(case):
    d=record(True)
    if case=='wrong_abi': d['abi']=2
    if case=='bool_abi': d['abi']=True
    if case=='outside_allowed': d['checks']['outside_read']='OK'
    if case=='inside_denied': d['checks']['allowed_write']='DENIED'
    if case=='wrong_status': d['status']='PASS'
    if case=='extra': d['extra']=True
    if case=='missing': d.pop('abi')
    with pytest.raises(p.net.Violation): p._file_evidence(json.dumps(d).encode(),True)


def test_unavailable_evidence():
    with pytest.raises(p.net.Unavailable): p._file_evidence(b'{"status":"NOT_VERIFIED","abi":null,"checks":null}',True)


def test_duplicate_evidence():
    with pytest.raises(p.net.Violation): p._file_evidence(b'{"abi":7,"abi":8}',True)


@pytest.mark.parametrize('isolated',[False,True])
def test_effects(tmp_path,isolated):
    for g in ('allowed','outside'):
        (tmp_path/g).mkdir();(tmp_path/g/'read.bin').write_bytes(b'A');(tmp_path/g/'write.bin').write_bytes(b'A' if isolated and g=='outside' else b'B')
    assert p._effects(tmp_path,isolated)
    (tmp_path/'allowed/write.bin').write_bytes(b'A')
    assert not p._effects(tmp_path,isolated)


def test_root_guard(monkeypatch):
    monkeypatch.setattr(p.os,'geteuid',lambda:0)
    r=p.run_probe();assert r['status']=='NOT_VERIFIED' and r['actual_aws'] is False


@pytest.mark.parametrize('case',['pass','unavailable','violation'])
def test_no_fallback(monkeypatch,case):
    monkeypatch.setattr(p.os,'geteuid',lambda:1000)
    monkeypatch.setattr(p.net,'UNSHARE',p.WORKER)
    monkeypatch.setattr(p.net,'_snapshot',lambda _: {})
    seen=[]
    def one(parent,isolated):
        seen.append(isolated)
        if isolated and case=='unavailable': raise p.net.Unavailable('TEST_UNAVAILABLE')
        if isolated and case=='violation': raise p.net.Violation('TEST_VIOLATION')
        return {'synthetic':True}
    monkeypatch.setattr(p,'_one',one)
    r=p.run_probe();assert seen==[False,True]
    assert r['status']=={'pass':'COMBINED_BOUNDARY_PROBE_PASS','unavailable':'NOT_VERIFIED','violation':'FAIL'}[case]
    assert r['release_approval']=='PENDING' and r['actual_aws'] is False


def test_worker_no_arguments():
    r=subprocess.run([sys.executable,'-I','-S','-B',str(p.WORKER)],capture_output=True,timeout=10)
    assert r.returncode==2 and not r.stdout and not r.stderr
