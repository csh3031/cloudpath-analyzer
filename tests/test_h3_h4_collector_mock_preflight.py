"""Independent fixed synthetic admission, durable audit and recipient replay."""

import hashlib
import io
import json
import os
import socket
import stat
import subprocess
import sys
from zipfile import ZipFile

import pytest

from scripts import collector_mock_handoff as handoff, collector_mock_preflight as preflight
from scripts.collector_mock_bundle import build_mock_bundles
from scripts.collector_plan import PlanError


def snapshot(path):
    return {entry.name: entry.read_bytes() for entry in path.iterdir()}


def invoke(action, root, *, stdin=''):
    return subprocess.run([sys.executable, '-m', 'scripts.collector_mock_preflight', action,
                           '--root', str(root)], input=stdin, text=True, capture_output=True, timeout=5)


def test_terminal_commands_reproduce_audit_in_separate_recipient_root(tmp_path):
    sender = tmp_path / 'sender'
    receiver = tmp_path / 'receiver'
    for directory in (sender, receiver):
        directory.mkdir(mode=0o700)
    outcome = invoke('run', sender)
    assert outcome.returncode == 0 and not outcome.stderr
    result = json.loads(outcome.stdout)
    assert result['status'] == 'MOCK_PREFLIGHT_COMPLETE'
    assert result['ledger_state'] == 'FINISHED'
    assert result['attempts'] == 1
    assert result['controls'] == {
        'missing_receipt': 'INVALID_RECEIPT_FIELDS',
        'wrong_scope': 'SCOPE_MISMATCH',
        'expired': 'APPROVAL_EXPIRED_OR_INVALID',
        'cancelled': 'CANCELLED_OR_INVALID',
        'budget': 'BUDGET_EXHAUSTED_OR_INVALID',
        'outside_plan': 'OPERATION_NOT_APPROVED',
        'terminal_replay': 'LEDGER_STATE_DENIED',
    }
    initial = snapshot(sender)
    assert len(initial) == 3 and all(name.endswith('.json') for name in initial)
    confirmation = result['local_confirmation']
    assert len(confirmation) == 64
    exported = invoke('export', sender, stdin=confirmation + '\n')
    assert exported.returncode == 0 and not exported.stderr
    export_report = json.loads(exported.stdout)
    assert export_report['status'] == 'SYNTHETIC_AUDIT_EXPORTED'
    archive = sender / preflight.ARCHIVE_NAME
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert {name: (sender / name).read_bytes() for name in initial} == initial
    assert sorted(snapshot(sender)) == sorted(list(initial) + [archive.name])
    raw = archive.read_bytes()
    assert export_report['archive_sha256'] == hashlib.sha256(raw).hexdigest()
    assert confirmation.encode() not in raw
    with ZipFile(io.BytesIO(raw)) as z:
        assert set(z.namelist()) == set(handoff.NAMES)
        assert b'vpc-00000000' not in b''.join(z.read(name) for name in z.namelist())
    target = receiver / preflight.ARCHIVE_NAME
    target.write_bytes(raw)
    verified = invoke('verify', receiver)
    assert verified.returncode == 0 and not verified.stderr
    received = json.loads(verified.stdout)
    assert received['status'] == 'SYNTHETIC_AUDIT_CONSISTENT_ONLY'
    assert received['archive_sha256'] == export_report['archive_sha256']
    assert received['authenticated_sender'] is False
    assert received['ledger_verified_at_receiver'] is False
    assert snapshot(receiver) == {target.name: raw}
    for report in (result, export_report, received):
        assert report['live_admission'] == 'DENIED' and report['product_gate'] == 'OPEN'
        assert report['security_measurements'] == 'NOT_PERFORMED'
        assert report['actual_dispatch'] is False


@pytest.mark.parametrize('wrong', ['', 'wrong', '0'*64, 'a'*200])
def test_export_fails_closed_without_exact_confirmation(tmp_path, wrong):
    preflight.run(tmp_path)
    before = snapshot(tmp_path)
    outcome = invoke('export', tmp_path, stdin=wrong + '\n')
    assert outcome.returncode == 2
    assert json.loads(outcome.stdout)['reason'] == 'HANDOFF_CONFIRMATION'
    assert snapshot(tmp_path) == before


def test_run_never_reissues_finished_receipt(tmp_path):
    preflight.run(tmp_path)
    before = snapshot(tmp_path)
    outcome = invoke('run', tmp_path)
    assert outcome.returncode == 2
    assert json.loads(outcome.stdout)['reason'] == 'PREFLIGHT_RECEIPT_ALREADY_REGISTERED'
    assert snapshot(tmp_path) == before


def test_export_needs_local_finished_terminal(tmp_path):
    first = tmp_path / 'first'
    second = tmp_path / 'second'
    for directory in (first, second):
        directory.mkdir(mode=0o700)
    confirmation = preflight.run(first)['local_confirmation']
    outcome = invoke('export', second, stdin=confirmation + '\n')
    assert outcome.returncode == 2
    assert json.loads(outcome.stdout)['reason'] == 'HANDOFF_LEDGER_NOT_FINISHED'
    assert not list(second.iterdir())


def test_export_refuses_changed_terminal(tmp_path):
    confirmation = preflight.run(tmp_path)['local_confirmation']
    terminal, = tmp_path.glob('*.3.json')
    terminal.write_bytes(b'{}')
    previous = snapshot(tmp_path)
    with pytest.raises(PlanError, match='LEDGER_RECORD_INVALID'):
        preflight.export(tmp_path, confirmation)
    assert snapshot(tmp_path) == previous


@pytest.mark.parametrize('kind', ['preexisting_archive', 'symlink'])
def test_export_never_overwrites_or_follows_existing_output(tmp_path, kind):
    confirmation = preflight.run(tmp_path)['local_confirmation']
    destination = tmp_path / preflight.ARCHIVE_NAME
    sentinel = tmp_path / 'previous'
    sentinel.write_bytes(b'independent original')
    if kind == 'symlink':
        destination.symlink_to(sentinel)
    else:
        destination.write_bytes(b'independent original')
    before = snapshot(tmp_path)
    with pytest.raises(FileExistsError):
        preflight.export(tmp_path, confirmation)
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize('file_kind', ['symlink', 'fifo', 'directory', 'oversize', 'invalid_zip'])
def test_verifier_refuses_non_regular_or_invalid_input(tmp_path, file_kind):
    archive = tmp_path / preflight.ARCHIVE_NAME
    if file_kind == 'symlink':
        archive.symlink_to('/dev/null')
    elif file_kind == 'fifo':
        os.mkfifo(archive)
    elif file_kind == 'directory':
        archive.mkdir()
    elif file_kind == 'oversize':
        archive.write_bytes(b' ' * (handoff.MAX_ZIP_BYTES + 1))
    else:
        archive.write_bytes(b'invalid ZIP content')
    result = invoke('verify', tmp_path)
    assert result.returncode == 2
    assert json.loads(result.stdout)['status'] == 'MOCK_PREFLIGHT_BLOCKED'


def test_verifier_rejects_other_structurally_consistent_synthetic_audit(tmp_path):
    *context, fixtures = preflight._context()
    fixtures['describe-vpcs'][0]['elapsed_ms'] = 2
    data = handoff._archive(build_mock_bundles(*context, fixtures)['audit'])
    assert handoff.verify_transfer(data, *context)['status'] == 'SYNTHETIC_AUDIT_CONSISTENT_ONLY'
    archive = tmp_path / preflight.ARCHIVE_NAME
    archive.write_bytes(data)
    with pytest.raises(PlanError, match='PREFLIGHT_AUDIT_FIXTURE_MISMATCH'):
        preflight.verify(tmp_path)
    assert archive.read_bytes() == data


def test_run_rejects_unexpected_control_success_before_ledger_changes(tmp_path, monkeypatch):
    monkeypatch.setattr(preflight, 'check_mock_candidate', lambda *a, **kw: {'actual_dispatch': False})
    with pytest.raises(PlanError, match='PREFLIGHT_NEGATIVE_CONTROL_NOT_REJECTED'):
        preflight.run(tmp_path)
    assert not list(tmp_path.iterdir())


def test_export_removes_incomplete_artifact_after_a_write_failure(tmp_path, monkeypatch):
    confirmation = preflight.run(tmp_path)['local_confirmation']
    before = snapshot(tmp_path)
    original = preflight._write

    def failed_write(parent, name, data, created):
        original(parent, name, data[:8], created)
        raise OSError('injected local readback failure')

    monkeypatch.setattr(preflight, '_write', failed_write)
    with pytest.raises(OSError, match='injected'):
        preflight.export(tmp_path, confirmation)
    assert snapshot(tmp_path) == before


def test_scope_is_strictly_local_no_socket_or_child(tmp_path, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail('unexpected socket or child launch')

    monkeypatch.setattr(socket, 'socket', unexpected)
    monkeypatch.setattr(subprocess, 'Popen', unexpected)
    confirmation = preflight.run(tmp_path)['local_confirmation']
    preflight.export(tmp_path, confirmation)
    assert preflight.verify(tmp_path)['status'] == 'SYNTHETIC_AUDIT_CONSISTENT_ONLY'


@pytest.mark.parametrize('directory_type', ['symlink', 'permissive'])
def test_nonprivate_root_is_rejected(tmp_path, directory_type):
    directory = tmp_path / 'public'
    directory.mkdir()
    directory.chmod(0o755)
    root = directory
    if directory_type == 'symlink':
        root = tmp_path / 'link'
        root.symlink_to(directory, target_is_directory=True)
    result = invoke('run', root)
    assert result.returncode == 2
    assert json.loads(result.stdout)['status'] == 'MOCK_PREFLIGHT_BLOCKED'
    assert not list(directory.iterdir())
