import os
import resource
import subprocess
import sys
import threading
from pathlib import Path
import pytest
from scripts import collector_mock_limits as m
from scripts import collector_mock_isolated as isolated
from scripts.collector_plan import PlanError


def fixture():
    return 'Limit Soft Limit Hard Limit Units\n' + ''.join(
        f'{name}    {v}    {v}    {u}\n' for name, _, v, u in m.LIMITS)


def test_valid():
    assert m.verify_text(fixture()) == {n:v for n,_,v,_ in m.LIMITS}

@pytest.mark.parametrize('index',range(5))
def test_wrong_soft(index):
    n,_,v,u=m.LIMITS[index]
    with pytest.raises(RuntimeError,match='MISMATCH'):
        m.verify_text(fixture().replace(f'{n}    {v}    {v}',f'{n}    {v+1}    {v}'))

@pytest.mark.parametrize('index',range(5))
def test_wrong_hard(index):
    n,_,v,u=m.LIMITS[index]
    with pytest.raises(RuntimeError,match='MISMATCH'):
        m.verify_text(fixture().replace(f'{n}    {v}    {v}',f'{n}    {v}    unlimited'))

@pytest.mark.parametrize('index',range(5))
def test_missing(index):
    n,_,v,u=m.LIMITS[index]
    with pytest.raises(RuntimeError,match='MISMATCH'):
        m.verify_text(fixture().replace(f'{n}    {v}    {v}    {u}\n',''))


def test_duplicate():
    with pytest.raises(RuntimeError,match='MISMATCH'):
        m.verify_text(fixture()+fixture().splitlines()[1]+'\n')


def test_wrong_unit():
    with pytest.raises(RuntimeError,match='MISMATCH'):
        m.verify_text(fixture().replace('seconds','bytes'))


def test_missing_header():
    with pytest.raises(RuntimeError,match='INVALID'):m.verify_text('')

@pytest.mark.parametrize('pid',[0,-1,True,'1'])
def test_bad_pid(pid):
    with pytest.raises(RuntimeError,match='PID_INVALID'):m.observe(pid)


def test_incompatible_inherited(monkeypatch):
    monkeypatch.setattr(m.resource,'getrlimit',lambda key:(0,0))
    monkeypatch.setattr(m.resource,'setrlimit',lambda *a:pytest.fail('must not modify'))
    with pytest.raises(RuntimeError,match='INHERITED_LIMIT'):m.install()


def test_actual_mock_control():
    audit,b=isolated._trial(threading.Event(),5,False)
    assert audit==isolated.fixed_audit()
    assert b['resource_limits']=={n:v for n,_,v,_ in m.LIMITS}
    assert b['resource_observations']==2


def test_observation_failure_abandons(tmp_path,monkeypatch):
    root=tmp_path/'ledger';root.mkdir(mode=0o700)
    isolated.transition(root,*isolated.context(),1001,'REGISTER')
    # Control is used only inside this test to exercise actual child cleanup.
    original=isolated._trial
    monkeypatch.setattr(isolated,'_trial',lambda ev,t,restricted:original(ev,t,False))
    def bad(pid):raise RuntimeError('MOCK_RESOURCE_OBSERVATION_UNAVAILABLE')
    monkeypatch.setattr(m,'observe',bad)
    with pytest.raises(PlanError,match='BOUNDARY_NOT_VERIFIED'):
        isolated.execute_isolated(root,threading.Event())
    assert isolated.transition(root,*isolated.context(),1002,'INSPECT')['state']=='ABANDONED'


def test_actual_small_file_ceiling(tmp_path):
    # Fixed child, synthetic temporary file only; no changes to parent limits.
    code='''import os,resource,signal,sys
from scripts.collector_mock_limits import install
install()
signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
with open(sys.argv[1],'wb',buffering=0) as f:
    f.write(b'A'*(1024*1024))
    try:f.write(b'B')
    except OSError as e:
        import errno
        assert e.errno==errno.EFBIG
    else:raise AssertionError('limit not enforced')
'''
    f=tmp_path/'synthetic.bin'
    p=subprocess.run([sys.executable,'-S','-B','-c',code,str(f)],capture_output=True,timeout=5)
    assert p.returncode==0,p.stderr
    assert f.stat().st_size==1024*1024
