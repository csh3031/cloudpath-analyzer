import os
import subprocess
import sys
import threading
from pathlib import Path
import pytest
from scripts import collector_mock_run_lock as lock
from scripts import collector_mock_isolated as isolated
from scripts import collector_mock_recovery as recovery
from scripts.collector_plan import PlanError

@pytest.fixture
def root(tmp_path):
    p=tmp_path/'ledger';p.mkdir(mode=0o700);return p

def op(root,action,now=1001):
    return isolated.transition(root,*isolated.context(),now,action)

def test_observation_absent_does_not_create(root):
    result=lock.observe(root)
    assert result['lock_state']=='NO_LOCK_FILE' and list(root.iterdir())==[]
    assert result['process_liveness']=='NOT_VERIFIED' and not result['cleanup_authorized']

def test_held_then_free(root):
    with lock.own(root):
        assert lock.observe(root)['lock_state']=='COOPERATING_OWNER_OBSERVED'
        with pytest.raises(PlanError,match='BUSY'):
            with lock.own(root):pass
    assert lock.observe(root)['lock_state']=='LOCK_FREE_AT_OBSERVATION'
    assert (root/lock.NAME).stat().st_size==0
    with lock.own(root):pass

@pytest.mark.parametrize('kind',['mode','data','link','hardlink','directory','fifo'])
def test_unsafe_lock(root,tmp_path,kind):
    p=root/lock.NAME
    if kind=='link':p.symlink_to('/dev/null')
    elif kind=='directory':p.mkdir(mode=0o700)
    elif kind=='fifo':os.mkfifo(p,0o600)
    else:
        p.write_bytes(b'X' if kind=='data' else b'');p.chmod(0o644 if kind=='mode' else 0o600)
        if kind=='hardlink':os.link(p,tmp_path/'alias')
    assert lock.observe(root)['lock_state']=='LOCK_NOT_VERIFIED'
    with pytest.raises(PlanError):
        with lock.own(root):pass

def test_lock_before_claim(root,monkeypatch):
    op(root,'REGISTER')
    monkeypatch.setattr(isolated,'_trial',lambda *a:pytest.fail('unexpected execution'))
    with lock.own(root):
        with pytest.raises(PlanError,match='BUSY'):isolated.execute_isolated(root,threading.Event())
    assert op(root,'INSPECT')['state']=='READY'

def test_lock_during_trial_and_commit(root,monkeypatch):
    op(root,'REGISTER')
    def trial(*a):
        assert lock.observe(root)['lock_state']=='COOPERATING_OWNER_OBSERVED'
        return isolated.fixed_audit(),{}
    real=isolated.transition
    def transition(*a,**kw):
        assert lock.observe(root)['lock_state']=='COOPERATING_OWNER_OBSERVED'
        return real(*a,**kw)
    monkeypatch.setattr(isolated,'_trial',trial);monkeypatch.setattr(isolated,'transition',transition)
    assert isolated.execute_isolated(root,threading.Event())['ledger_state']=='FINISHED'
    assert lock.observe(root)['lock_state']=='LOCK_FREE_AT_OBSERVATION'

def test_lock_released_on_failure(root,monkeypatch):
    op(root,'REGISTER')
    def fail(*a):raise ValueError('synthetic failure')
    monkeypatch.setattr(isolated,'_trial',fail)
    with pytest.raises(PlanError):isolated.execute_isolated(root,threading.Event())
    assert lock.observe(root)['lock_state']=='LOCK_FREE_AT_OBSERVATION'
    assert op(root,'INSPECT')['state']=='ABANDONED'

def test_cross_process_and_abrupt_exit(root):
    op(root,'REGISTER')
    code='''import os,sys
from pathlib import Path
from scripts import collector_mock_run_lock as lock
from scripts import collector_mock_recovery as r
p=Path(sys.argv[1])
with lock.own(p):
 r.transition(p,*r.context(),1001,'CLAIM')
 print('READY',flush=True)
 sys.stdin.read(1)
 os._exit(17)
'''
    with subprocess.Popen([sys.executable,'-B','-c',code,str(root)],cwd=Path(__file__).resolve().parents[1],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as child:
        try:
            import select
            assert select.select([child.stdout],[],[],5)[0]
            assert child.stdout.readline().strip()=='READY'
            assert lock.observe(root)['lock_state']=='COOPERATING_OWNER_OBSERVED'
            with pytest.raises(PlanError,match='BUSY'):isolated.execute_isolated(root,threading.Event())
            child.stdin.write('X');child.stdin.flush();assert child.wait(timeout=5)==17
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=5)
    result=lock.observe(root)
    assert result['lock_state']=='LOCK_FREE_AT_OBSERVATION' and not result['cleanup_authorized']
    assert recovery.review(root)['ledger_state']=='CLAIMED'
    with pytest.raises(PlanError):isolated.execute_isolated(root,threading.Event())
