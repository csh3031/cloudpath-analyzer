"""The worker deadline applies even when the server cannot handle requests."""

import multiprocessing
from time import sleep

from backend.iac import workspace_jobs


def _long_calculation(sender, app, body):
    with sender:
        sleep(30)


def test_deadline_reaps_live_worker_without_http_service(monkeypatch):
    monkeypatch.setattr(workspace_jobs, 'TIME_LIMIT', .5)
    monkeypatch.setattr(workspace_jobs, '_calculate', _long_calculation)
    jobs = workspace_jobs.WorkspaceJobs()
    # A simple picklable fixture stands in for the app. No HTTP server drives expiry.
    from types import SimpleNamespace
    app = SimpleNamespace(identity='current')
    try:
        status, job = jobs.start(app, {'input_identity': app.identity})
        assert status == 202
        _, worker, _, _, timer = jobs.job
        pid = worker.pid
        assert worker.is_alive()
        timer.join(timeout=5)
        assert not timer.is_alive()
        assert jobs.job is None
        assert pid not in {child.pid for child in multiprocessing.active_children()}
        assert jobs.handle(job, cancel=False)[0] == 404
    finally:
        jobs.clear()


def test_old_deadline_does_not_clear_replacement_worker(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(workspace_jobs, 'TIME_LIMIT', 10)
    monkeypatch.setattr(workspace_jobs, '_calculate', _long_calculation)
    jobs = workspace_jobs.WorkspaceJobs()
    app = SimpleNamespace(identity='current')
    body = {'input_identity': app.identity}
    try:
        _, original = jobs.start(app, body)
        assert jobs.handle(original, cancel=True)[0] == 200
        status, replacement = jobs.start(app, body)
        assert status == 202 and replacement != original
        jobs._expire(original['job_id'])
        assert jobs.handle(replacement, cancel=True)[0] == 200
    finally:
        jobs.clear()
