import hashlib
import json
import os
import stat
from types import SimpleNamespace

import pytest

from scripts import collector_mock_store as store
from scripts.collector_plan import SCHEMA, PlanError, plan_digest, record_mock_approval
from scripts.collector_mock_bundle import build_mock_bundles

A = 'describe-vpcs'
V = 'vpc-00000000'
SECRET = 'SYNTHETIC_STORAGE_CANARY'


def inputs():
    p = dict(schema=SCHEMA, mode='MOCK_ONLY', account='000000000000', partition='aws',
             region='us-east-1', vpc_id=V, operations=[A], max_attempts=2, expires_at=1100)
    receipt = record_mock_approval(p, plan_digest(p), 1000)
    identity = dict(mode='MOCK_ONLY', account=p['account'], partition='aws', region=p['region'])
    fixtures = {A: [dict(outcome='DONE', elapsed_ms=1, cancelled=False,
                        raw=json.dumps({'Vpcs':[{'VpcId':V}], 'ignored':SECRET}).encode())]}
    return p, receipt, identity, 1000, fixtures


@pytest.fixture
def root(tmp_path):
    p = tmp_path/'output'
    p.mkdir(mode=0o700)
    return p


def save(root):
    return root/store.store_mock_bundles(root, *inputs())['run_directory']


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_exact_bundles(root):
    run = save(root)
    for group, bundle in build_mock_bundles(*inputs()).items():
        assert set(p.name for p in (run/group).iterdir()) == set(bundle)
        for name, data in bundle.items():
            assert (run/group/name).read_bytes() == data
    assert json.loads((run/'mock-write-complete.json').read_bytes())['security_measurements']=='NOT_PERFORMED'


def test_permissions(root):
    run = save(root)
    for p in [run, *run.rglob('*')]:
        assert mode(p)==(0o700 if p.is_dir() else 0o600)
        assert p.stat().st_uid==os.geteuid()
        assert not p.is_symlink()


def test_audit_separation(root):
    run = save(root)
    private = (run/'private/mock-private.json').read_bytes()
    audit = b''.join(p.read_bytes() for p in (run/'audit').iterdir())
    for value in (V, SECRET, 'us-east-1', '000000000000', hashlib.sha256(private).hexdigest()):
        assert value.encode() not in audit


def test_multiple_runs(root):
    first, second = save(root), save(root)
    assert first != second and first.is_dir() and second.is_dir()


@pytest.mark.parametrize('permission',[0o755,0o770,0o777,0o750])
def test_public_root(root,permission):
    root.chmod(permission)
    with pytest.raises(store.StoreError,match='PRIVATE_DIRECTORY_REQUIRED'):
        save(root)
    assert not list(root.iterdir())


def test_missing_root(root):
    with pytest.raises(store.StoreError,match='STORAGE_FAILED'):
        save(root/'absent')
    assert not list(root.iterdir())


def test_root_is_file(root):
    f=root/'file';f.write_bytes(b'preserve')
    with pytest.raises(store.StoreError):
        save(f)
    assert f.read_bytes()==b'preserve'


def test_symlink_root(root):
    link=root.parent/'link';link.symlink_to(root,target_is_directory=True)
    with pytest.raises(store.StoreError):
        save(link)
    assert not list(root.iterdir())


def test_symlink_ancestor(root):
    link=root.parent/'link';link.symlink_to(root.parent,target_is_directory=True)
    with pytest.raises(store.StoreError):
        save(link/root.name)
    assert not list(root.iterdir())


@pytest.mark.parametrize('path',['relative','/','/tmp/../tmp','/tmp//test','/tmp/./test','/tmp/test/','/tmp/\x00test'])
def test_invalid_path(path):
    with pytest.raises(store.StoreError,match='INVALID_OUTPUT_ROOT'):
        store.store_mock_bundles(path,*inputs())


def test_collision(root,monkeypatch):
    name='mock-'+'0'*32
    old=root/name;old.mkdir();sentinel=old/'sentinel';sentinel.write_bytes(b'old')
    monkeypatch.setattr(store.uuid,'uuid4',lambda:SimpleNamespace(hex='0'*32))
    with pytest.raises(store.StoreError,match='STORAGE_FAILED'):
        save(root)
    assert sentinel.read_bytes()==b'old'


def test_collision_symlink(root,monkeypatch):
    outside=root.parent/'outside';outside.mkdir();sentinel=outside/'sentinel';sentinel.write_bytes(b'old')
    name='mock-'+'0'*32;(root/name).symlink_to(outside,target_is_directory=True)
    monkeypatch.setattr(store.uuid,'uuid4',lambda:SimpleNamespace(hex='0'*32))
    with pytest.raises(store.StoreError,match='STORAGE_FAILED'):
        save(root)
    assert list(outside.iterdir())==[sentinel]
    assert sentinel.read_bytes()==b'old'


@pytest.mark.parametrize('failure_at',[1,2,3,4,5])
def test_write_failure_cleanup(root,monkeypatch,failure_at):
    original=store._write;counter=0
    def fail(*args):
        nonlocal counter
        counter+=1
        original(*args)
        if counter==failure_at:
            raise OSError(SECRET)
    monkeypatch.setattr(store,'_write',fail)
    with pytest.raises(store.StoreError,match='^STORAGE_FAILED$'):
        save(root)
    assert not list(root.iterdir())


def test_readback_failure(root,monkeypatch):
    monkeypatch.setattr(store.os,'read',lambda fd,n:b'')
    with pytest.raises(store.StoreError,match='STORAGE_READBACK_MISMATCH'):
        save(root)
    assert not list(root.iterdir())


def test_fsync_failure(root,monkeypatch):
    monkeypatch.setattr(store.os,'fsync',lambda fd:(_ for _ in ()).throw(OSError(SECRET)))
    with pytest.raises(store.StoreError,match='^STORAGE_FAILED$'):
        save(root)
    assert not list(root.iterdir())


def test_interrupt(root,monkeypatch):
    original=store._write
    def stop(*args):
        original(*args)
        raise KeyboardInterrupt()
    monkeypatch.setattr(store,'_write',stop)
    with pytest.raises(KeyboardInterrupt):
        save(root)
    assert not list(root.iterdir())


def test_cleanup_error(root,monkeypatch):
    original=store._write
    def stop(*args):
        original(*args)
        raise OSError(SECRET)
    monkeypatch.setattr(store,'_write',stop)
    with monkeypatch.context() as m:
        m.setattr(store.os,'unlink',lambda *a,**kw:(_ for _ in ()).throw(OSError(SECRET)))
        with pytest.raises(store.StoreError,match='^STORAGE_CLEANUP_INCOMPLETE$'):
            save(root)
    assert len(list(root.iterdir()))==1
    assert not list(root.rglob('mock-write-complete.json'))


def test_plan_failure_no_write(root):
    p,r,i,t,f=inputs();p['vpc_id']='vpc-11111111'
    with pytest.raises(PlanError):
        store.store_mock_bundles(root,p,r,i,t,f)
    assert not list(root.iterdir())


def test_no_root_execution(root,monkeypatch):
    monkeypatch.setattr(store.os,'geteuid',lambda:0)
    with pytest.raises(store.StoreError,match='PRIVILEGED_STORAGE_DENIED'):
        save(root)
    assert not list(root.iterdir())


def test_no_windows_execution(root,monkeypatch):
    monkeypatch.setattr(store.sys,'platform','win32')
    with pytest.raises(store.StoreError,match='UNSUPPORTED_STORAGE_PLATFORM'):
        save(root)
    assert not list(root.iterdir())
