import json
import os
import subprocess
import sys
import threading
import time
import pytest
from scripts import collector_mock_isolated as m
from scripts.collector_plan import PlanError
from scripts.collector_mock_ledger import transition

@pytest.fixture
def root(tmp_path):
    p=tmp_path/'ledger';p.mkdir(mode=0o700);return p

def op(root,action,now=1001):return transition(root,*m.context(),now,action)
def execute(root,ev=None,**kw):return m.execute_isolated(root,ev if ev is not None else threading.Event(),**kw)

def test_real_control():
    audit,b=m._trial(threading.Event(),5,False)
    assert audit==m.fixed_audit() and b['parent_file_effects_verified'] and b['landlock_abi'] is None
    assert b['network']['namespace_separate'] is False

@pytest.mark.parametrize('value',[0,-1,11,True,'5'])
def test_bad_timeout(root,value):
    op(root,'REGISTER')
    with pytest.raises(PlanError,match='INPUT_INVALID'):execute(root,timeout_seconds=value)
    assert op(root,'INSPECT')['state']=='READY'

def test_cancel_before_claim(root):
    op(root,'REGISTER');e=threading.Event();e.set()
    with pytest.raises(PlanError,match='CANCELLED'):execute(root,e)
    assert op(root,'INSPECT')['state']=='READY'

@pytest.mark.parametrize('state',['UNREGISTERED','REVOKED','CLAIMED','ABANDONED'])
def test_no_launch_without_claim(root,state,monkeypatch):
    if state!='UNREGISTERED':op(root,'REGISTER')
    if state=='REVOKED':op(root,'REVOKE')
    if state in ('CLAIMED','ABANDONED'):op(root,'CLAIM')
    if state=='ABANDONED':op(root,'ABANDON')
    monkeypatch.setattr(m,'_trial',lambda *a:pytest.fail('unexpected launch'))
    with pytest.raises(PlanError):execute(root)

def test_no_fallback(root,monkeypatch):
    op(root,'REGISTER');calls=[]
    def fail(e,t,restricted):calls.append(restricted);raise m.net.Unavailable('TEST')
    monkeypatch.setattr(m,'_trial',fail)
    with pytest.raises(PlanError,match='BOUNDARY_NOT_VERIFIED'):execute(root)
    assert calls==[True] and op(root,'INSPECT')['state']=='ABANDONED'
    with pytest.raises(PlanError):execute(root)
    assert calls==[True]

def test_commit_mocked_trial(root,monkeypatch):
    op(root,'REGISTER');calls=[]
    def trial(e,t,restricted):calls.append(restricted);return m.fixed_audit(),{'test_fixture':True}
    monkeypatch.setattr(m,'_trial',trial)
    out=execute(root)
    assert calls==[True] and out['ledger_state']=='FINISHED' and out['actual_dispatch'] is False
    assert out['audit_sha256']==op(root,'INSPECT',1002)['audit_sha256']
    with pytest.raises(PlanError):execute(root)

@pytest.mark.parametrize('kind',['cancel','timeout','bad_protocol'])
def test_real_child_fault(root,monkeypatch,kind):
    op(root,'REGISTER');ev=threading.Event();real=subprocess.Popen;children=[]
    def launch(*a,**k):
        code='print("bad",flush=True)' if kind=='bad_protocol' else 'import time;time.sleep(5)'
        p=real([sys.executable,'-I','-S','-B','-c',code],**k);children.append(p)
        if kind=='cancel':ev.set()
        return p
    monkeypatch.setattr(m.subprocess,'Popen',launch)
    with pytest.raises(PlanError,match={'cancel':'CANCELLED','timeout':'TIMEOUT','bad_protocol':'BOUNDARY_NOT_VERIFIED'}[kind]):execute(root,ev,timeout_seconds=.1 if kind=='timeout' else 5)
    assert len(children)==1 and children[0].poll() is not None
    assert op(root,'INSPECT')['state']=='ABANDONED'

@pytest.mark.parametrize('raw',[b'{}',b'not-json',b'{"x":1,"x":2}'])
def test_invalid_audit(raw):
    with pytest.raises(PlanError):m._audit(raw)

def test_exact_audit():assert m._audit(json.dumps(m.fixed_audit()).encode())==m.fixed_audit()

def test_cleanup_uncertain(root,monkeypatch):
    op(root,'REGISTER')
    def fail(*a):raise PlanError('MOCK_ISOLATED_CLEANUP_UNCERTAIN')
    monkeypatch.setattr(m,'_trial',fail)
    with pytest.raises(PlanError,match='CLEANUP_UNCERTAIN'):execute(root)
    assert op(root,'INSPECT')['state']=='CLAIMED'

@pytest.mark.parametrize('after',[False,True])
def test_terminal_uncertain(root,monkeypatch,after):
    op(root,'REGISTER');calls=[]
    monkeypatch.setattr(m,'_trial',lambda *a:(m.fixed_audit(),{}))
    def fail(*a,**kw):
        calls.append(a[-1])
        if a[-1]=='FINISH':
            if after:transition(*a,**kw)
            raise OSError('injected')
        return transition(*a,**kw)
    monkeypatch.setattr(m,'transition',fail)
    with pytest.raises(PlanError,match='TERMINAL_UNCERTAIN'):execute(root)
    assert calls==['CLAIM','FINISH'] and op(root,'INSPECT',1002)['state']==('FINISHED' if after else 'CLAIMED')
