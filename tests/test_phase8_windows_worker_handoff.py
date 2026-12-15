"""Exercise the isolated worker's startup and its private request pipe."""
import multiprocessing
from pathlib import Path
import subprocess
import sys
from time import monotonic, sleep
from types import SimpleNamespace

import pytest

from backend.iac import workspace_jobs, workspace_process


def summarize_input(app, body):
    return {'identity': app.identity, 'size': len(body['payload'])}


def delay_before_reading(request, sender, calculate):
    with request, sender:
        sleep(8)


def slow_analysis(app, body):
    sleep(8)


def test_large_input_is_sent_after_bootstrap(monkeypatch):
    monkeypatch.setattr(workspace_jobs, 'USE_SCRIPT_WORKER', False)
    context = multiprocessing.get_context('spawn')
    calls = []

    def process(*, target, args, daemon):
        calls.append((target, args, daemon))
        return context.Process(target=target, args=args, daemon=daemon)

    monkeypatch.setattr(workspace_jobs.multiprocessing, 'get_context',
                        lambda method: SimpleNamespace(Pipe=context.Pipe, Process=process) if method == 'spawn' else None)
    payload = {'payload': 'x' * (1024 * 1024)}
    app = SimpleNamespace(identity='approved', html=b'x' * (256 * 1024))
    jobs = workspace_jobs.WorkspaceJobs()
    try:
        assert jobs.calculate(app, payload, analysis=summarize_input) == (
            200, {'identity': 'approved', 'size': len(payload['payload'])})
        (target, args, daemon), = calls
        assert target is workspace_jobs._receive_request and daemon is True
        assert len(args) == 3 and args[2] is workspace_jobs._calculate
    finally:
        jobs.clear()


def test_expiry_closes_blocked_request_pipe_and_allows_retry(monkeypatch):
    monkeypatch.setattr(workspace_jobs, 'USE_SCRIPT_WORKER', False)
    jobs = workspace_jobs.WorkspaceJobs()
    existing = {process.pid for process in multiprocessing.active_children()}
    app = SimpleNamespace(identity='approved')
    body = {'payload': 'x' * (1024 * 1024)}
    try:
        with monkeypatch.context() as settings:
            settings.setattr(workspace_jobs, 'TIME_LIMIT', .4)
            settings.setattr(workspace_jobs, '_receive_request', delay_before_reading)
            started = monotonic()
            status, _ = jobs.calculate(app, body, analysis=summarize_input)
            assert status == 504 and monotonic() - started < 4
        assert jobs.job is None
        assert {process.pid for process in multiprocessing.active_children()} <= existing
        assert jobs.calculate(app, body, analysis=summarize_input)[0] == 200
    finally:
        jobs.clear()


def test_script_worker_launches_with_only_a_fixed_script_and_transfers_large_input(monkeypatch):
    monkeypatch.setattr(workspace_jobs, 'USE_SCRIPT_WORKER', True)
    original_popen = subprocess.Popen
    invocations = []

    def record(command, **options):
        invocations.append((command, options))
        return original_popen(command, **options)

    monkeypatch.setattr(workspace_process.subprocess, 'Popen', record)
    jobs = workspace_jobs.WorkspaceJobs()
    app = SimpleNamespace(identity='approved', html=b'x' * (256 * 1024))
    body = {'payload':'x' * (1024 * 1024)}
    try:
        assert jobs.calculate(app, body, analysis=summarize_input) == (200, {'identity':'approved','size':1024*1024})
        (command, options), = invocations
        assert command == [sys.executable,'-I','-B',str(Path(workspace_process.__file__).resolve())]
        assert options['stdin'] == options['stdout'] == subprocess.PIPE and not options.get('shell')
    finally:
        jobs.clear()


@pytest.mark.parametrize('delay', ['before-boot', 'during-analysis'])
def test_script_worker_expires_and_reaps_at_both_phases(monkeypatch, tmp_path, delay):
    monkeypatch.setattr(workspace_jobs, 'USE_SCRIPT_WORKER', True)
    jobs = workspace_jobs.WorkspaceJobs()
    app = SimpleNamespace(identity='approved')
    body = {'payload':'x' * (1024 * 1024)}
    processes = []

    class ObservedWorker(workspace_process.ScriptWorker):
        def __init__(self):
            if delay == 'before-boot':
                script = tmp_path / 'delayed.py'
                script.write_text('from time import sleep\nsleep(8)\n')
                self.process = subprocess.Popen([sys.executable,'-I','-B',str(script)], stdin=subprocess.PIPE,
                                                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
                self.phase = 'process-created'
            else:
                super().__init__()
            processes.append(self)

    try:
        with monkeypatch.context() as settings:
            settings.setattr(workspace_jobs, 'ScriptWorker', ObservedWorker)
            settings.setattr(workspace_jobs, 'TIME_LIMIT', 1)
            started = monotonic()
            status, _ = jobs.calculate(app, body, analysis=slow_analysis)
            assert status == 504 and monotonic() - started < 4
        worker, = processes
        assert worker.phase == ('process-created' if delay == 'before-boot' else 'worker-entered')
        assert jobs.job is None and not worker.is_alive()
        assert worker.process.stdin.closed and worker.process.stdout.closed
        assert jobs.calculate(app, body, analysis=summarize_input)[0] == 200
    finally:
        jobs.clear()


def test_script_worker_exiting_before_handshake_releases_slot(monkeypatch, tmp_path):
    monkeypatch.setattr(workspace_jobs, 'USE_SCRIPT_WORKER', True)
    script = tmp_path / 'exited.py'
    script.write_text('raise SystemExit(23)\n')

    class ExitedWorker(workspace_process.ScriptWorker):
        def __init__(self):
            self.process = subprocess.Popen([sys.executable,'-I','-B',str(script)], stdin=subprocess.PIPE,
                                            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)

    jobs = workspace_jobs.WorkspaceJobs()
    app = SimpleNamespace(identity='approved')
    body = {'payload':'x'}
    try:
        with monkeypatch.context() as settings:
            settings.setattr(workspace_jobs, 'ScriptWorker', ExitedWorker)
            settings.setattr(workspace_jobs, 'TIME_LIMIT', 4)
            with pytest.raises(RuntimeError, match='Analysis calculation failed'):
                jobs.calculate(app, body, analysis=summarize_input)
        assert jobs.job is None
        assert jobs.calculate(app, body, analysis=summarize_input)[0] == 200
    finally:
        jobs.clear()
