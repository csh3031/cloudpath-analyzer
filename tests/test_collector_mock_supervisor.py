import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
import pytest
from scripts import collector_mock_supervisor as s
from scripts.collector_mock_ledger import transition
from scripts.collector_plan import PlanError

@pytest.fixture
def root(tmp_path):
    p=tmp_path/'ledger';p.mkdir(mode=0o700);return p

def op(root,action,now=1001):return transition(root,*s.context(),now,action)

def run(root,ev=None,**kw):return s.execute_supervised(root,ev if ev is not None else threading.Event(),**kw)

def test_real_child(root):
    op(root,'REGISTER');r=run(root)
    assert r['status']=='MOCK_COMPLETE' and r['direct_child_reaped'] is True
    assert r['audit_sha256']==op(root,'INSPECT',1002)['audit_sha256']
    assert r['live_admission']=='DENIED' and r['actual_dispatch'] is False

def test_cancel_before_claim(root):
    op(root,'REGISTER');e=threading.Event();e.set()
    with pytest.raises(PlanError,match='CANCELLED'):run(root,e)
    assert op(root,'INSPECT')['state']=='READY'

@pytest.mark.parametrize('value',[0,-1,11,True,'5'])
def test_bad_timeout(root,value):
    op(root,'REGISTER')
    with pytest.raises(PlanError,match='INPUT_INVALID'):run(root,timeout_seconds=value)
    assert op(root,'INSPECT')['state']=='READY'

@pytest.mark.parametrize('state',['UNREGISTERED','REVOKED','CLAIMED','ABANDONED','FINISHED'])
def test_no_launch_without_claim(root,state,monkeypatch):
    if state!='UNREGISTERED':op(root,'REGISTER')
    if state=='REVOKED':op(root,'REVOKE')
    if state in ('CLAIMED','ABANDONED'):op(root,'CLAIM')
    if state=='ABANDONED':op(root,'ABANDON')
    if state=='FINISHED':run(root)
    monkeypatch.setattr(s.subprocess,'Popen',lambda *a,**k:pytest.fail('unexpected launch'))
    with pytest.raises(PlanError):run(root)

@pytest.mark.parametrize('kind',['cancel','timeout','bad_output','nonzero','stderr'])
def test_real_child_failure(root,monkeypatch,kind):
    op(root,'REGISTER');ev=threading.Event();real=subprocess.Popen;children=[]
    code={'cancel':'import time; time.sleep(5)','timeout':'import time; time.sleep(5)',
          'bad_output':'print("{}")','nonzero':'raise SystemExit(3)',
          'stderr':'import sys; print("bad",file=sys.stderr)'}[kind]
    def start(*a,**k):
        p=real([sys.executable,'-I','-S','-B','-c',code],**k);children.append(p)
        if kind=='cancel':ev.set()
        return p
    monkeypatch.setattr(s.subprocess,'Popen',start)
    with pytest.raises(PlanError,match={'cancel':'CANCELLED','timeout':'TIMEOUT'}.get(kind,'WORK_FAILED')):
        run(root,ev,timeout_seconds=.1 if kind=='timeout' else 5)
    assert len(children)==1 and children[0].poll() is not None
    assert op(root,'INSPECT')['state']=='ABANDONED'
    with pytest.raises(PlanError):run(root)

def test_cleanup_uncertain(root,monkeypatch):
    op(root,'REGISTER');original=s._reap
    def fail(child):original(child);raise OSError('injected')
    monkeypatch.setattr(s,'_reap',fail)
    with pytest.raises(PlanError,match='CLEANUP_UNCERTAIN'):run(root)
    assert op(root,'INSPECT')['state']=='CLAIMED'

@pytest.mark.parametrize('after',[False,True])
def test_terminal_ambiguity(root,monkeypatch,after):
    op(root,'REGISTER');calls=[]
    def fail(*a,**k):
        calls.append(a[-1])
        if a[-1]=='FINISH':
            if after:transition(*a,**k)
            raise OSError('injected')
        return transition(*a,**k)
    monkeypatch.setattr(s,'transition',fail)
    with pytest.raises(PlanError,match='TERMINAL_UNCERTAIN'):run(root)
    assert calls==['CLAIM','FINISH']
    assert op(root,'INSPECT',1002)['state']==('FINISHED' if after else 'CLAIMED')

def test_thread_race(root):
    op(root,'REGISTER')
    def go(_):
        try:return run(root)['status']
        except PlanError:return 'DENIED'
    with ThreadPoolExecutor(max_workers=4) as pool:out=list(pool.map(go,range(4)))
    assert out.count('MOCK_COMPLETE')==1 and out.count('DENIED')==3
