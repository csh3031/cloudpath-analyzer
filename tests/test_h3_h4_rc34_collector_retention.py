"""Collector CLI retention with explicit confirmation and scoped logical disposal."""

import json
import os
import subprocess
import sys

import pytest

from scripts import collector_mock_preflight as preflight
from scripts import collector_mock_retention as retention
from scripts.collector_mock_delete import DeleteError
from scripts.collector_mock_lifecycle import LifecycleError
from scripts.collector_plan import PlanError


def invoke(root, action, *args, confirmation=''):
    process = subprocess.run(
        [sys.executable, '-m', 'scripts.collector_mock_retention', action, '--root', str(root), *args],
        input=confirmation + '\n', capture_output=True, text=True, timeout=10,
    )
    assert not process.stderr, process.stderr
    report = json.loads(process.stdout)
    assert report['mode'] == 'MOCK_ONLY' and report['automatic_delete'] is False
    assert report['live_admission'] == 'DENIED' and report['security_measurements'] == 'NOT_PERFORMED'
    assert str(root) not in process.stdout
    return process.returncode, report


@pytest.fixture
def managed(tmp_path):
    exported = preflight.run(tmp_path)['local_confirmation']
    local = retention.preview_store(tmp_path)['local_confirmation']
    run = retention.store(tmp_path, local)['run_directory']
    return tmp_path, run, exported, local


def test_cli_preserves_ledger_and_export_during_logical_disposal(tmp_path):
    export_confirmation = preflight.run(tmp_path)['local_confirmation']
    preflight.export(tmp_path, export_confirmation)
    existing = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    status, store_preview = invoke(tmp_path, 'preview-store')
    assert status == 0 and store_preview['scope'] == 'COMPLETE_MANAGED_RUN'
    failed, report = invoke(tmp_path, 'store', confirmation=export_confirmation)
    assert failed == 2 and report['reason'] == 'RETENTION_CONFIRMATION_MISMATCH'
    status, stored = invoke(tmp_path, 'store', confirmation=store_preview['local_confirmation'])
    assert status == 0 and 'local_confirmation' not in stored
    run = stored['run_directory']
    basis = ('--run', run, '--now', '100')
    assert invoke(tmp_path, 'review', *basis)[1]['review']['action'] == 'RETAIN'
    due = (*basis, '--session-ended')
    report = invoke(tmp_path, 'review', *due)[1]
    assert report['review']['action'] == 'EXPLICIT_DELETE_PREVIEW_REQUIRED' and run not in json.dumps(report)
    status, preview = invoke(tmp_path, 'preview-delete', *due)
    assert status == 0 and preview['file_count'] == 5 and preview['directory_count'] == 3
    assert preview['external_copies'] == 'OUTSIDE_MANAGED_SCOPE' and (tmp_path / run).is_dir()
    status, removed = invoke(tmp_path, 'delete', *due, confirmation=preview['local_confirmation'])
    assert status == 0 and removed['status'] == 'MANAGED_PATHS_REMOVED'
    assert removed['media_sanitization'] == 'NOT_PERFORMED' and 'local_confirmation' not in removed
    assert invoke(tmp_path, 'review', *due)[1]['review']['action'] == 'NO_MANAGED_PATH_OBSERVED'
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == existing
    assert preflight.verify(tmp_path)['status'] == 'SYNTHETIC_AUDIT_CONSISTENT_ONLY'


@pytest.mark.parametrize('policy, now, ended, expiry, due', [
    (None, 100, False, None, False), (None, 100, True, None, True),
    ('TIMED', 99, True, 100, False), ('TIMED', 100, True, 100, True),
    ('PERSISTENT', 100, True, None, False),
])
def test_expiry_controls_preview_without_removing_files(managed, policy, now, ended, expiry, due):
    root, run, _, _ = managed
    options = dict(policy=policy, now=now, session_ended=ended, expires_at=expiry)
    reviewed = retention.review_or_delete(root, run, 'review', **options)
    assert (reviewed['review']['retention']['decision'] == 'REVIEW_DELETE') is due
    if due:
        assert retention.review_or_delete(root, run, 'preview-delete', **options)['file_count'] == 5
    else:
        with pytest.raises(LifecycleError, match='RETENTION_DELETE_NOT_ELIGIBLE'):
            retention.review_or_delete(root, run, 'preview-delete', **options)
    assert (root / run / 'mock-write-complete.json').is_file()


def test_storage_confirmation_is_bound_to_completed_root(tmp_path):
    first, second = (tmp_path / name for name in ('first', 'second'))
    for root in (first, second):
        root.mkdir(mode=0o700)
    with pytest.raises(PlanError, match='HANDOFF_LEDGER_NOT_FINISHED'):
        retention.preview_store(first)
    for root in (first, second):
        preflight.run(root)
    confirmation = retention.preview_store(first)['local_confirmation']
    assert confirmation != retention.preview_store(second)['local_confirmation']
    with pytest.raises(LifecycleError, match='RETENTION_CONFIRMATION_MISMATCH'):
        retention.store(second, confirmation)
    assert not list(second.glob('mock-*'))


@pytest.mark.parametrize('change', ['policy', 'expiry', 'digest', 'run'])
def test_delete_refuses_stale_or_wrong_confirmation(managed, change):
    root, run, _, local = managed
    options = dict(policy='TIMED', now=101, session_ended=True, expires_at=100)
    confirmation = retention.review_or_delete(root, run, 'preview-delete', **options)['local_confirmation']
    other = run
    if change == 'policy':
        options.update(policy='SESSION_ONLY', expires_at=None)
    if change == 'expiry':
        options['expires_at'] = 101
    if change == 'digest':
        confirmation = '0' * 64
    if change == 'run':
        other = retention.store(root, local)['run_directory']
    with pytest.raises(LifecycleError, match='RETENTION_CONFIRMATION_MISMATCH'):
        retention.review_or_delete(root, other, 'delete', confirmation=confirmation, **options)
    assert (root / run).is_dir() and (root / other).is_dir()


@pytest.mark.parametrize('change', ['extra_file', 'hardlink', 'owner_mode'])
def test_invalid_layout_is_reserved_for_manual_inspection(managed, change):
    root, run, _, _ = managed
    private = root / run / 'private' / 'mock-private.json'
    if change == 'extra_file':
        (root / run / 'unrelated').write_bytes(b'keep')
    if change == 'hardlink':
        os.link(private, root / 'copy')
    if change == 'owner_mode':
        private.chmod(0o644)
    options = dict(now=100, session_ended=True)
    assert retention.review_or_delete(root, run, 'review', **options)['review']['action'] == 'INSPECT_MANUALLY'
    with pytest.raises(DeleteError):
        retention.review_or_delete(root, run, 'preview-delete', **options)
    assert private.is_file()


def test_mutation_refuses_busy_root(managed):
    root, run, _, _ = managed
    with retention._managed_root(root, mutation=False):
        assert retention.review_or_delete(root, run, 'review', now=100, session_ended=True)
        with pytest.raises(LifecycleError, match='RETENTION_ROOT_BUSY'):
            retention.review_or_delete(root, run, 'delete', now=100, session_ended=True, confirmation='0'*64)
    assert (root / run).is_dir()


def test_elapsed_policy_waits_for_asserted_session_end(managed):
    root, run, _, _ = managed
    options = dict(policy='TIMED', expires_at=100, now=101, session_ended=True)
    confirmation = retention.review_or_delete(root, run, 'preview-delete', **options)['local_confirmation']
    options['session_ended'] = False
    assert retention.review_or_delete(root, run, 'review', **options)['review']['action'] == 'WAIT_FOR_SESSION_END'
    with pytest.raises(LifecycleError, match='RETENTION_SESSION_NOT_ENDED'):
        retention.review_or_delete(root, run, 'delete', confirmation=confirmation, **options)
    assert (root / run).is_dir()


def test_interrupted_disposal_reports_manual_inspection_and_preserves_other_runs(managed, monkeypatch):
    from scripts import collector_mock_delete

    root, run, _, local = managed
    other = retention.store(root, local)['run_directory']
    options = dict(now=100, session_ended=True)
    confirmation = retention.review_or_delete(root, run, 'preview-delete', **options)['local_confirmation']
    unlink = os.unlink

    def fail_after_marker(name, *, dir_fd=None):
        if name == 'mock-private.json':
            raise PermissionError('synthetic fault')
        return unlink(name, dir_fd=dir_fd)

    with monkeypatch.context() as faults:
        faults.setattr(collector_mock_delete.os, 'unlink', fail_after_marker)
        with pytest.raises(DeleteError, match='LOGICAL_DELETE_INCOMPLETE_OR_UNCONFIRMED'):
            retention.review_or_delete(root, run, 'delete', confirmation=confirmation, **options)
    assert retention.review_or_delete(root, run, 'review', **options)['review']['action'] == 'INSPECT_MANUALLY'
    assert not (root / run / 'mock-write-complete.json').exists()
    assert (root / other / 'mock-write-complete.json').is_file()
