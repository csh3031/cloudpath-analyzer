import json
import os
import signal
import subprocess
import sys
import threading
import pytest
from scripts import collector_mock_lifetime as m
from scripts import collector_mock_isolated as isolated
from scripts.collector_plan import PlanError

@pytest.mark.parametrize('value',[None,True,0,1,-1,'2'])
def test_bad_parent(value):
    with pytest.raises(RuntimeError,match='PARENT_MISMATCH'):m._parent(value)

def test_wrong_parent():
    with pytest.raises(RuntimeError,match='PARENT_MISMATCH'):m._parent(os.getppid()+1)

def test_arm_checks_before_call(monkeypatch):
    monkeypatch.setattr(m,'_prctl',lambda *a:pytest.fail('unexpected kernel call'))
    with pytest.raises(RuntimeError,match='PARENT_MISMATCH'):m.arm(os.getppid()+1)

def test_verify_rejects_unarmed(monkeypatch):
    monkeypatch.setattr(m,'_prctl',lambda *a:None)
    with pytest.raises(RuntimeError,match='NOT_ARMED'):m.verify(os.getppid())

def test_verify_parent_changed(monkeypatch):
    calls=iter([123,124]);monkeypatch.setattr(m.os,'getppid',lambda:next(calls))
    def fake(option,arg):
        import ctypes
        ctypes.c_int.from_address(arg).value=signal.SIGKILL
    monkeypatch.setattr(m,'_prctl',fake)
    with pytest.raises(RuntimeError,match='PARENT_MISMATCH'):m.verify(123)

def test_arm_kernel_failure(monkeypatch):
    def fail(*a):raise OSError('synthetic')
    monkeypatch.setattr(m,'_prctl',fail)
    with pytest.raises(OSError):m.arm(os.getppid())

def test_actual_calibration():
    p=subprocess.run([sys.executable,'-I','-S','-B',m.__file__],capture_output=True,timeout=20)
    assert p.returncode==0,p.stderr
    r=json.loads(p.stdout)
    assert r==dict(control='SURVIVED_PARENT_EXIT_THEN_REAPED',armed='SIGNALLED_AND_REAPED',control_pipe_open_during_parent_exit=True,scope='FIXED_SYNTHETIC_DIRECT_CHILD_ONLY',status='MOCK_LIFETIME_CALIBRATION_PASS')

def test_actual_worker_control():
    audit,b=isolated._trial(threading.Event(),5,False)
    assert audit==isolated.fixed_audit() and b['parent_lifetime_confirmations']==2

def test_bad_lifetime_protocol_abandons(tmp_path,monkeypatch):
    root=tmp_path/'ledger';root.mkdir(mode=0o700)
    isolated.transition(root,*isolated.context(),1001,'REGISTER')
    real=isolated._trial;line=isolated._line
    monkeypatch.setattr(isolated,'_trial',lambda ev,t,restricted:real(ev,t,False))
    def bad(*args):
        data=line(*args)
        return b'WRONG' if data==b'CP_MOCK_LIFETIME_ARMED' else data
    monkeypatch.setattr(isolated,'_line',bad)
    with pytest.raises(PlanError,match='BOUNDARY_NOT_VERIFIED'):isolated.execute_isolated(root,threading.Event())
    assert isolated.transition(root,*isolated.context(),1002,'INSPECT')['state']=='ABANDONED'
