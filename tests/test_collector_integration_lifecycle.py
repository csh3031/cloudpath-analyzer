"""Real local fixed-fixture pipe/lifecycle checks. No network or credentials."""
import os
import threading
import time
import pytest
from scripts import collector_analyzer_integration as m


def worker(tmp_path, monkeypatch, code):
    path = tmp_path / 'fixed_fixture.py'
    path.write_text(code)
    monkeypatch.setattr(m, '_worker_path', lambda: path)
    scratch = tmp_path / 'scratch'
    scratch.mkdir(mode=0o700)
    return scratch


def test_bounded_child_exact_reply_and_private_group(tmp_path, monkeypatch):
    scratch = worker(tmp_path, monkeypatch, """
import os, sys
data = sys.stdin.buffer.read()
assert os.getpid() == os.getpgrp() == os.getsid(0)
sys.stdout.buffer.write(data)
""")
    p = m._capture_child(b'x'*m.MAX_REPLY, scratch, threading.Event())
    assert p.returncode == 0 and p.stdout == b'x'*m.MAX_REPLY and p.stderr == b''


@pytest.mark.parametrize('source,reason',[
    ("import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write(b'x'*100000)", 'INTEGRATION_CHILD_OUTPUT_LIMIT'),
    ("import sys; sys.stdin.buffer.read(); sys.stderr.buffer.write(b'bad')", 'INTEGRATION_CHILD_STDERR'),
    ("import time; time.sleep(30)", 'INTEGRATION_CHILD_TIMEOUT'),
    ("import os,time; os.close(0); time.sleep(30)", 'INTEGRATION_CHILD_INPUT_REJECTED'),
])
def test_actual_child_failures(tmp_path, monkeypatch, source, reason):
    scratch = worker(tmp_path, monkeypatch, source)
    monkeypatch.setattr(m, 'TIMEOUT', 0.8)
    payload = b'x'*m.MAX_SNAPSHOT if 'close(0)' in source else b'x'
    with pytest.raises(m.PlanError, match=reason):
        m._capture_child(payload, scratch, threading.Event())


def test_active_cancel_while_child_waits(tmp_path, monkeypatch):
    scratch = worker(tmp_path, monkeypatch, """
import sys,time
sys.stdin.buffer.read()
time.sleep(30)
""")
    cancelled = threading.Event()
    timer = threading.Timer(0.25, cancelled.set)
    timer.start()
    start = time.monotonic()
    try:
        with pytest.raises(m.PlanError, match='INTEGRATION_CANCELLED'):
            m._capture_child(b'fixture', scratch, cancelled)
        assert time.monotonic()-start < m.TIMEOUT
    finally:
        timer.cancel()
        timer.join()


def test_cancel_before_spawn(tmp_path, monkeypatch):
    cancelled = threading.Event(); cancelled.set()
    def unexpected(*args, **kwargs):
        pytest.fail('cancelled child started')
    monkeypatch.setattr(m.subprocess, 'Popen', unexpected)
    with pytest.raises(m.PlanError, match='INTEGRATION_CANCELLED'):
        m._capture_child(b'fixture', tmp_path, cancelled)


@pytest.mark.parametrize('raw',[b'', b'x'*(m.MAX_SNAPSHOT+1), 'not-bytes'], ids=['empty','oversize','wrong-type'])
def test_input_limit_before_spawn(tmp_path, monkeypatch, raw):
    def unexpected(*args, **kwargs):
        pytest.fail('invalid child started')
    monkeypatch.setattr(m.subprocess, 'Popen', unexpected)
    with pytest.raises(m.PlanError, match='INTEGRATION_SIZE'):
        m._capture_child(raw, tmp_path, threading.Event())


def test_large_input_drained_without_deadlock(tmp_path, monkeypatch):
    scratch = worker(tmp_path, monkeypatch, """
import sys
data = sys.stdin.buffer.read()
sys.stdout.buffer.write(str(len(data)).encode())
""")
    p = m._capture_child(b'x'*m.MAX_SNAPSHOT, scratch, threading.Event())
    assert p.returncode == 0 and p.stdout == str(m.MAX_SNAPSHOT).encode()


def test_child_nonzero_not_success(tmp_path, monkeypatch):
    scratch = worker(tmp_path, monkeypatch, """
import sys
sys.stdin.buffer.read()
sys.stdout.buffer.write(b'{}')
sys.exit(9)
""")
    p = m._capture_child(b'fixture', scratch, threading.Event())
    assert p.returncode == 9

def test_nondefault_child_reaper_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(m.signal, 'getsignal', lambda sig: m.signal.SIG_IGN)
    def unexpected(*args, **kwargs):
        pytest.fail('child spawned without sole-owner prerequisite')
    monkeypatch.setattr(m.subprocess, 'Popen', unexpected)
    with pytest.raises(m.PlanError, match='INTEGRATION_CHILD_OWNER_REQUIRED'):
        m._capture_child(b'fixture', tmp_path, threading.Event())
