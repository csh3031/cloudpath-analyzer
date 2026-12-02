"""One fixed synthetic child under a consumed ledger approval, no live dispatch.

Cancellation is local, cooperative at the parent checkpoints; commit is the
point of no return. No process tree containment, real identity or OS sandbox.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from scripts.collector_plan import SCHEMA, PlanError, plan_digest, record_mock_approval, _require
from scripts.collector_mock_admission import MockAdmission, verify_mock_audit
from scripts.collector_mock_ledger import transition, _digest
from scripts.collector_mock_process import _environment, _unique


def context():
    p = dict(schema=SCHEMA, mode='MOCK_ONLY', partition='aws', account='000000000000',
             region='us-east-1', vpc_id='vpc-00000000', operations=['describe-vpcs'],
             max_attempts=1, expires_at=1100)
    r = record_mock_approval(p, plan_digest(p), 1000)
    i = {k: p[k] for k in ('mode', 'partition', 'account', 'region')}
    return p, r, i


def fixed_audit():
    p,r,i = context()
    f = {'describe-vpcs': [dict(outcome='DONE', elapsed_ms=1, cancelled=False,
                                raw=b'{"Vpcs":[{"VpcId":"vpc-00000000"}]}')]}
    return MockAdmission(p,r,i,1001).run(f)['mock_audit']


def _reap(child):
    # Only this owned direct child, never an arbitrary PID or process group.
    if child.poll() is None:
        child.kill()
    child.communicate(timeout=2)
    _require(child.poll() is not None, 'MOCK_SUPERVISOR_CLEANUP_UNCERTAIN')


def _observe(child, cancelled, deadline):
    while True:
        _require(not cancelled.is_set(), 'MOCK_SUPERVISOR_CANCELLED')
        left = deadline - time.monotonic()
        _require(left > 0, 'MOCK_SUPERVISOR_TIMEOUT')
        try:
            out, err = child.communicate(timeout=min(left, .05))
        except subprocess.TimeoutExpired:
            continue
        _require(time.monotonic() < deadline, 'MOCK_SUPERVISOR_TIMEOUT')
        _require(not cancelled.is_set(), 'MOCK_SUPERVISOR_CANCELLED')
        _require(child.returncode == 0 and err == b'' and 0 < len(out) <= 8192,
                 'MOCK_SUPERVISOR_CHILD_REJECTED')
        try:
            audit = json.loads(out, object_pairs_hook=_unique)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise PlanError('MOCK_SUPERVISOR_CHILD_REJECTED') from None
        p,r,i = context()
        verify_mock_audit(p,r,i,1001,audit)
        _require(audit == fixed_audit(), 'MOCK_SUPERVISOR_CHILD_REJECTED')
        return audit


def execute_supervised(root, cancelled, *, timeout_seconds=5):
    """Fixed context only. Caller registers context() receipt before invocation.

    Local Event is not a durable revocation signal. Timeout bounds child work,
    not launch, ledger lock/fsync or cleanup. Once terminal commit begins,
    cancellation cannot roll it back. No credentials, user commands or input.
    """
    _require(sys.platform.startswith('linux') and os.geteuid()!=0,
             'MOCK_SUPERVISOR_NONROOT_REQUIRED')
    _require(type(cancelled) is threading.Event and type(timeout_seconds) in (int,float)
             and .01 <= timeout_seconds <= 10, 'MOCK_SUPERVISOR_INPUT_INVALID')
    _require(not cancelled.is_set(), 'MOCK_SUPERVISOR_CANCELLED')
    p,r,i = context(); transition(root,p,r,i,1001,'CLAIM')
    child = None
    try:
        _require(not cancelled.is_set(), 'MOCK_SUPERVISOR_CANCELLED')
        with tempfile.TemporaryDirectory(prefix='cp-supervised-mock-') as scratch:
            worker=Path(__file__).resolve().with_name('collector_mock_supervisor_worker.py')
            child=subprocess.Popen([sys.executable,'-I','-S','-B',str(worker)],
                cwd=scratch,env=_environment(scratch),stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True,shell=False)
            try:
                audit=_observe(child,cancelled,time.monotonic()+timeout_seconds)
            finally:
                try:
                    _reap(child)
                except Exception:
                    raise PlanError('MOCK_SUPERVISOR_CLEANUP_UNCERTAIN') from None
            _require(not cancelled.is_set(), 'MOCK_SUPERVISOR_CANCELLED')
        _require(not cancelled.is_set(), 'MOCK_SUPERVISOR_CANCELLED')
    except BaseException as exc:
        if isinstance(exc,PlanError) and str(exc)=='MOCK_SUPERVISOR_CLEANUP_UNCERTAIN':
            raise
        try:
            transition(root,p,r,i,1001,'ABANDON')
        except Exception:
            raise PlanError('MOCK_SUPERVISOR_TERMINAL_UNCERTAIN') from None
        if isinstance(exc,PlanError) and str(exc) in ('MOCK_SUPERVISOR_CANCELLED','MOCK_SUPERVISOR_TIMEOUT'):
            raise
        if isinstance(exc,Exception):
            raise PlanError('MOCK_SUPERVISOR_WORK_FAILED') from None
        raise
    try:
        record=transition(root,p,r,i,1002,'FINISH',audit=audit)
        _require(record['state']=='FINISHED' and record['audit_sha256']==_digest(audit),
                 'MOCK_SUPERVISOR_TERMINAL_UNCERTAIN')
    except Exception:
        raise PlanError('MOCK_SUPERVISOR_TERMINAL_UNCERTAIN') from None
    return dict(schema='cloudpath-mock-supervisor-v1',status='MOCK_COMPLETE',
                ledger_state='FINISHED',audit_sha256=record['audit_sha256'],
                attempts=audit['attempts'],direct_child_reaped=True,actual_dispatch=False,
                live_admission='DENIED',product_gate='OPEN',os_isolation='NOT_VERIFIED')
