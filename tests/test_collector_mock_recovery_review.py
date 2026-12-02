import os
import stat
import subprocess
import sys
import select
from pathlib import Path
import pytest
from scripts import collector_mock_recovery_review as review
from scripts import collector_mock_run_lock as lock
from scripts import collector_mock_ledger as ledger
from scripts import collector_mock_recovery as recovery

@pytest.fixture
def root(tmp_path):
    p=tmp_path/'ledger';p.mkdir(mode=0o700);return p

def op(root,action):
    return recovery.transition(root,*recovery.context(),1001,action)

def snap(root):
    return {str(p.relative_to(root)): (p.stat().st_mode, p.read_bytes() if p.is_file() else None) for p in root.rglob('*')}

def safe(result):
    assert result['process_liveness']=='NOT_VERIFIED'
    assert result['live_admission']=='DENIED' and result['product_gate']=='OPEN'
    assert result['read_only'] and not any(result[k] for k in ('cleanup_authorized','cleanup_performed','approval_reissued','actual_dispatch'))
    return result

def test_missing_lock(root):
    assert safe(review.review(root))['status']=='LOCK_ABSENT_NOT_VERIFIED'
    assert list(root.iterdir())==[]

@pytest.mark.parametrize('state',['UNREGISTERED','READY','CLAIMED','ABANDONED','REVOKED'])
def test_state(root,state):
    with lock.own(root):
        if state!='UNREGISTERED':op(root,'REGISTER')
        if state in ('CLAIMED','ABANDONED'):op(root,'CLAIM')
        if state=='ABANDONED':op(root,'ABANDON')
        if state=='REVOKED':op(root,'REVOKE')
    before=snap(root);out=safe(review.review(root))
    assert out['ledger_state']==state and out['workspace']=='ABSENT'
    assert out['status']==('REVIEW_REQUIRED' if state=='CLAIMED' else 'NO_RESIDUAL_OBSERVED')
    assert snap(root)==before

def test_held(root,monkeypatch):
    monkeypatch.setattr(ledger,'_load',lambda *a:pytest.fail('busy must not inspect'))
    with lock.own(root):
        out=safe(review.review(root));assert out['status']=='ACTIVE_COOPERATING_OWNER' and out['ledger_state'] is None

def test_ledger_busy(root):
    with lock.own(root):pass
    with ledger._locked(root):
        assert safe(review.review(root))['status']=='LEDGER_BUSY_NOT_VERIFIED'
    assert safe(review.review(root))['status']=='NO_RESIDUAL_OBSERVED'

def test_residual(root):
    with lock.own(root):
        op(root,'REGISTER');op(root,'CLAIM')
        w=root/recovery.NAME;w.mkdir(mode=0o700);(w/'allowed').mkdir(mode=0o700)
    before=snap(root);out=safe(review.review(root))
    assert (out['status'],out['ledger_state'],out['groups'],out['files'])==('REVIEW_REQUIRED','CLAIMED',1,0)
    assert snap(root)==before

@pytest.mark.parametrize('kind',['unknown','symlink','wrongmode'])
def test_bad_workspace(root,kind):
    with lock.own(root):pass
    w=root/recovery.NAME
    if kind=='symlink':w.symlink_to('/dev/null')
    else:
        intended_mode=0o700 if kind=='unknown' else 0o755
        w.mkdir(mode=0o700)
        # mkdir's requested mode is filtered by umask; set and verify the fixture.
        w.chmod(intended_mode)
        assert stat.S_IMODE(w.stat().st_mode)==intended_mode
        if kind=='unknown':(w/'unknown').touch()
    out=safe(review.review(root));assert out['status']=='REVIEW_NOT_VERIFIED' and out['ledger_state'] is None
    assert w.exists()

def test_bad_ledger(root):
    with lock.own(root):op(root,'REGISTER')
    p=next(root.glob('*.json'));p.write_bytes(b'broken')
    assert safe(review.review(root))['status']=='REVIEW_NOT_VERIFIED'
    assert p.read_bytes()==b'broken'

def test_bad_lock(root):
    p=root/lock.NAME;p.write_bytes(b'bad');p.chmod(0o600)
    assert safe(review.review(root))['status']=='REVIEW_NOT_VERIFIED'
    assert p.read_bytes()==b'bad'

def test_path_replaced(root,monkeypatch):
    with lock.own(root):pass
    real=ledger._load
    def change(*a):
        out=real(*a);(root/lock.NAME).rename(root/'old-lock');(root/lock.NAME).touch(mode=0o600);return out
    monkeypatch.setattr(ledger,'_load',change)
    assert safe(review.review(root))['status']=='REVIEW_NOT_VERIFIED'

def test_snapshot_lock_held(root,monkeypatch):
    with lock.own(root):pass
    real=ledger._load
    def inspect(*a):
        assert lock.observe(root)['lock_state']=='COOPERATING_OWNER_OBSERVED'
        return real(*a)
    monkeypatch.setattr(ledger,'_load',inspect)
    assert safe(review.review(root))['status']=='NO_RESIDUAL_OBSERVED'
    assert lock.observe(root)['lock_state']=='LOCK_FREE_AT_OBSERVATION'

def test_separate_process_interruption(root):
    code='''import os,sys
from pathlib import Path
from scripts import collector_mock_run_lock as l
from scripts import collector_mock_recovery as r
p=Path(sys.argv[1])
with l.own(p):
 r.transition(p,*r.context(),1001,'REGISTER')
 r.transition(p,*r.context(),1001,'CLAIM')
 with r.bind(p),r.workspace() as w:
  (w/'allowed').mkdir(mode=0o700)
  print('READY',flush=True)
  sys.stdin.read(1)
  os._exit(17)
'''
    with subprocess.Popen([sys.executable,'-B','-c',code,str(root)],cwd=Path(__file__).resolve().parents[1],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as child:
        try:
            assert select.select([child.stdout],[],[],5)[0] and child.stdout.readline().strip()=='READY'
            assert safe(review.review(root))['status']=='ACTIVE_COOPERATING_OWNER'
            child.stdin.write('X');child.stdin.flush();assert child.wait(timeout=5)==17
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=5)
    out=safe(review.review(root));assert out['status']=='REVIEW_REQUIRED' and out['ledger_state']=='CLAIMED' and out['workspace']=='RETAINED_SYNTHETIC_SHAPE'

def test_finished(root):
    from scripts.collector_mock_supervisor import fixed_audit
    with lock.own(root):
        op(root,'REGISTER');op(root,'CLAIM')
        recovery.transition(root,*recovery.context(),1002,'FINISH',audit=fixed_audit())
    out=safe(review.review(root));assert out['ledger_state']=='FINISHED' and out['status']=='NO_RESIDUAL_OBSERVED'

def test_unsafe_root(root):
    root.chmod(0o755)
    assert safe(review.review(root))['status']=='REVIEW_NOT_VERIFIED'
    assert not list(root.iterdir())

def test_root_replaced(root,monkeypatch):
    with lock.own(root):pass
    real=ledger._load
    def change(*a):
        out=real(*a);root.rename(root.with_name('old-root'));root.mkdir(mode=0o700);return out
    monkeypatch.setattr(ledger,'_load',change)
    assert safe(review.review(root))['status']=='REVIEW_NOT_VERIFIED'
