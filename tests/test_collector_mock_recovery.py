import os
import subprocess
import sys
import threading
from pathlib import Path
import pytest
from scripts import collector_mock_recovery as r
from scripts import collector_mock_isolated as m
from scripts.collector_plan import PlanError

@pytest.fixture
def root(tmp_path):
    p=tmp_path/'ledger';p.mkdir(mode=0o700);return p

def op(root,action):return r.transition(root,*r.context(),1001,action)

def fixture(p):
    for group in ('allowed','outside'):
        d=p/group;d.mkdir(mode=0o700)
        for name in ('read.bin','write.bin'):
            f=d/name;f.write_bytes(b'A');f.chmod(0o600)

@pytest.mark.parametrize('state',['UNREGISTERED','READY','CLAIMED','ABANDONED','REVOKED'])
def test_review_no_workspace(root,state):
    if state!='UNREGISTERED':op(root,'REGISTER')
    if state in ('CLAIMED','ABANDONED'):op(root,'CLAIM')
    if state=='ABANDONED':op(root,'ABANDON')
    if state=='REVOKED':op(root,'REVOKE')
    out=r.review(root)
    assert out['ledger_state']==state and out['workspace']=='ABSENT'
    assert out['status']==('REVIEW_REQUIRED' if state=='CLAIMED' else 'NO_RESIDUAL_OBSERVED')
    assert out['process_liveness']=='NOT_VERIFIED' and not out['approval_reissued']

def test_normal_managed_control(root):
    with r.bind(root):
        audit,b=m._trial(threading.Event(),5,False)
    assert audit==m.fixed_audit() and b['parent_file_effects_verified']
    assert not (root/r.NAME).exists()

def test_success_cleanup(root):
    with r.bind(root),r.workspace() as p:fixture(p)
    assert not (root/r.NAME).exists()

def test_failed_trial_retained(root):
    op(root,'REGISTER');op(root,'CLAIM')
    with pytest.raises(ValueError),r.bind(root),r.workspace() as p:
        fixture(p);raise ValueError('synthetic interruption')
    out=r.review(root)
    assert out['workspace']=='RETAINED_SYNTHETIC_SHAPE' and out['files']==4 and out['ledger_state']=='CLAIMED'
    with pytest.raises(PlanError):m.execute_isolated(root,threading.Event())
    assert (root/r.NAME/'allowed/read.bin').read_bytes()==b'A'

def test_existing_workspace_no_overwrite(root):
    p=root/r.NAME;p.mkdir(mode=0o700);fixture(p)
    with pytest.raises(FileExistsError),r.bind(root),r.workspace():pass
    assert r.review(root)['files']==4

def test_partial_workspace(root):
    p=root/r.NAME;p.mkdir(mode=0o700);(p/'allowed').mkdir(mode=0o700)
    out=r.review(root);assert out['groups']==1 and out['files']==0 and out['status']=='REVIEW_REQUIRED'

def test_symlink_workspace(root,tmp_path):
    other=tmp_path/'outside';other.mkdir(mode=0o700);(root/r.NAME).symlink_to(other,target_is_directory=True)
    assert r.review(root)['workspace']=='UNSAFE_OR_UNREADABLE' and (root/r.NAME).is_symlink()

@pytest.mark.parametrize('kind',['extra','link','hardlink','mode','oversize','directory'])
def test_unsafe_entries(root,tmp_path,kind):
    p=root/r.NAME;p.mkdir(mode=0o700);fixture(p);f=p/'allowed/read.bin'
    if kind=='extra':(p/'other').write_bytes(b'X')
    elif kind=='link':f.unlink();f.symlink_to('/dev/null')
    elif kind=='hardlink':os.link(f,tmp_path/'alias')
    elif kind=='mode':f.chmod(0o644)
    elif kind=='oversize':f.write_bytes(b'XX')
    elif kind=='directory':f.unlink();f.mkdir(mode=0o700)
    assert r.review(root)['workspace']=='UNSAFE_OR_UNREADABLE'
    assert p.exists() and not r.review(root)['cleanup_performed']

def test_unknown_blocks_normal_cleanup(root):
    with pytest.raises(PlanError),r.bind(root),r.workspace() as p:
        fixture(p);(p/'unknown').write_bytes(b'X')
    assert (p/'allowed/read.bin').exists() and (p/'unknown').exists()

def test_incomplete_blocks_normal_cleanup(root):
    with pytest.raises(PlanError),r.bind(root),r.workspace() as p:
        (p/'allowed').mkdir(mode=0o700)
    assert p.exists()

def test_abrupt_process_exit(root):
    op(root,'REGISTER')
    code='''import os,sys
from pathlib import Path
from scripts import collector_mock_recovery as r
p=Path(sys.argv[1]);r.transition(p,*r.context(),1001,'CLAIM')
with r.bind(p),r.workspace() as w:
 (w/'allowed').mkdir(mode=0o700)
 os._exit(17)
'''
    q=subprocess.run([sys.executable,'-B','-c',code,str(root)],cwd=Path(__file__).resolve().parents[1],timeout=10)
    assert q.returncode==17
    out=r.review(root)
    assert out['ledger_state']=='CLAIMED' and out['workspace']=='RETAINED_SYNTHETIC_SHAPE' and out['groups']==1
    assert not out['approval_reissued'] and out['process_liveness']=='NOT_VERIFIED'
    with pytest.raises(PlanError):m.execute_isolated(root,threading.Event())
