import json
import os
import pytest
from scripts import collector_mock_delete as deletion
from scripts.collector_mock_bundle import _bundle
from test_collector_mock_store import save


@pytest.fixture
def saved(tmp_path):
    root = tmp_path/'output'
    root.mkdir(mode=0o700)
    return root, save(root)


def preview(root, run):
    return deletion.preview_mock_delete(root, run.name)


def test_preview_no_change(saved):
    root, run = saved
    before = {p.relative_to(run): p.read_bytes() for p in run.rglob('*') if p.is_file()}
    p = preview(root, run)
    assert p['file_count'] == 5 and p['directory_count'] == 3
    assert p == preview(root, run)
    assert before == {p.relative_to(run): p.read_bytes() for p in run.rglob('*') if p.is_file()}


def test_logical_delete_and_other_run_preserved(saved):
    root, run = saved
    other = save(root)
    sentinel = root/'unmanaged'; sentinel.write_bytes(b'keep')
    before = {p.relative_to(other): p.read_bytes() for p in other.rglob('*') if p.is_file()}
    result = deletion.delete_mock_run(root, run.name, preview(root, run)['confirmation_private'])
    assert result == {'mode':'MOCK_ONLY','status':'MANAGED_PATHS_REMOVED','files_removed':5,
                      'directories_removed':3,'media_sanitization':'NOT_PERFORMED','external_copies':'NOT_VERIFIED'}
    assert not run.exists() and sentinel.read_bytes() == b'keep'
    assert before == {p.relative_to(other): p.read_bytes() for p in other.rglob('*') if p.is_file()}
    with pytest.raises(deletion.DeleteError):
        preview(root, run)


@pytest.mark.parametrize('run_id',['..','/tmp','mock-xyz','mock-'+'a'*31,'mock-'+'A'*32,'private',None])
def test_invalid_run_id(saved,run_id):
    root, run = saved
    with pytest.raises(deletion.DeleteError,match='INVALID_RUN_ID'):
        deletion.preview_mock_delete(root,run_id)
    assert run.exists()


@pytest.mark.parametrize('confirmation',[None,'','0'*64])
def test_wrong_confirmation(saved,confirmation):
    root, run = saved
    with pytest.raises(deletion.DeleteError,match='DELETE_CONFIRMATION_MISMATCH'):
        deletion.delete_mock_run(root,run.name,confirmation)
    assert len(list(run.rglob('*'))) == 7


def test_other_run_confirmation(saved):
    root, run = saved
    other = save(root)
    with pytest.raises(deletion.DeleteError,match='DELETE_CONFIRMATION_MISMATCH'):
        deletion.delete_mock_run(root,other.name,preview(root,run)['confirmation_private'])
    assert run.exists() and other.exists()


@pytest.mark.parametrize('location',['extra','private/extra','audit/extra'])
def test_unexpected_entries(saved,location):
    root, run = saved
    (run/location).write_bytes(b'keep')
    with pytest.raises(deletion.DeleteError,match='UNEXPECTED_RUN_LAYOUT'):
        preview(root,run)
    assert (run/location).read_bytes()==b'keep'


@pytest.mark.parametrize('relative',['mock-write-complete.json','private/manifest.json','audit/mock-audit.json'])
def test_missing_file(saved,relative):
    root,run=saved
    (run/relative).unlink()
    with pytest.raises(deletion.DeleteError): preview(root,run)
    assert run.exists()


def test_changed_valid_bundle_after_preview(saved):
    root,run=saved
    confirmation=preview(root,run)['confirmation_private']
    obj=json.loads((run/'private/mock-private.json').read_bytes())
    obj['status']='MOCK_PLAN_INCOMPLETE'
    for n,b in _bundle('mock-private.json',obj,visibility='PRIVATE').items():
        (run/'private'/n).write_bytes(b)
    with pytest.raises(deletion.DeleteError,match='DELETE_CONFIRMATION_MISMATCH'):
        deletion.delete_mock_run(root,run.name,confirmation)
    assert run.exists()


def test_bad_manifest(saved):
    root,run=saved
    (run/'private/manifest.json').write_bytes(b'{}')
    with pytest.raises(deletion.DeleteError,match='INVALID_SYNTHETIC_BUNDLE'): preview(root,run)
    assert run.exists()


def test_bad_marker(saved):
    root,run=saved
    (run/'mock-write-complete.json').write_bytes(b'{}')
    with pytest.raises(deletion.DeleteError,match='INVALID_COMPLETION_MARKER'): preview(root,run)


def test_symlink_file(saved,tmp_path):
    root,run=saved
    outside=tmp_path/'outside';outside.write_bytes(b'preserve')
    p=run/'private/mock-private.json';p.unlink();p.symlink_to(outside)
    with pytest.raises(deletion.DeleteError): preview(root,run)
    assert outside.read_bytes()==b'preserve'


def test_hardlink_file(saved,tmp_path):
    root,run=saved
    p=run/'private/mock-private.json'; outside=tmp_path/'outside';os.link(p,outside)
    with pytest.raises(deletion.DeleteError,match='UNSAFE_MANAGED_FILE'): preview(root,run)
    assert outside.read_bytes()==p.read_bytes()


def test_symlink_run(saved):
    root,run=saved
    link=root/('mock-'+'1'*32);link.symlink_to(run,target_is_directory=True)
    with pytest.raises(deletion.DeleteError): preview(root,link)
    assert run.exists()


def test_wrong_file_mode(saved):
    root,run=saved
    (run/'private/mock-private.json').chmod(0o644)
    with pytest.raises(deletion.DeleteError,match='UNSAFE_MANAGED_FILE'): preview(root,run)


def test_partial_error_never_success(saved,monkeypatch):
    root,run=saved
    confirmation=preview(root,run)['confirmation_private']
    original=deletion.os.unlink
    def fail(name,*a,**kw):
        if name=='mock-private.json': raise PermissionError('SYNTHETIC_PRIVATE_ERROR')
        return original(name,*a,**kw)
    with monkeypatch.context() as m:
        m.setattr(deletion.os,'unlink',fail)
        with pytest.raises(deletion.DeleteError,match='^LOGICAL_DELETE_INCOMPLETE_OR_UNCONFIRMED$'):
            deletion.delete_mock_run(root,run.name,confirmation)
    assert not (run/'mock-write-complete.json').exists() and (run/'private/mock-private.json').exists()
    with pytest.raises(deletion.DeleteError): preview(root,run)
