"""Synthetic-only approval consumption and independently observed boundary.

No actual dispatch, user commands, credentials or automatic unrestricted fallback.
This is not a sandbox for untrusted code or a complete security verdict.
"""
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import threading
import time

from scripts import collector_namespace_probe as net
from scripts import collector_mock_limits as limits
from scripts import collector_mock_fd_boundary as fd_boundary
from scripts import collector_mock_syscall_boundary as syscall_boundary
from scripts import collector_mock_recovery as recovery
from scripts import collector_mock_run_lock as run_lock
from scripts import collector_combined_boundary_probe as combined
from scripts.collector_mock_process import _environment, _unique
from scripts.collector_mock_supervisor import context, fixed_audit
from scripts.collector_mock_admission import verify_mock_audit
from scripts.collector_mock_ledger import transition, _digest, revocation_requested
from scripts.collector_mock_execution_contract import review_fixed
from scripts.collector_plan import PlanError, _require

WORKER=Path(__file__).resolve().with_name('collector_mock_isolated_worker.py')


def _checkpoint(cancelled,deadline):
    _require(not cancelled.is_set(),'MOCK_ISOLATED_CANCELLED')
    left=deadline-time.monotonic()
    _require(left>0,'MOCK_ISOLATED_TIMEOUT')
    return left


def _line(stream,cancelled,deadline,limit):
    data=bytearray()
    with selectors.DefaultSelector() as sel:
        sel.register(stream,selectors.EVENT_READ)
        while len(data)<=limit:
            if not sel.select(min(.05,_checkpoint(cancelled,deadline))):continue
            part=os.read(stream.fileno(),1)
            _require(bool(part),'MOCK_ISOLATED_CHILD_REJECTED')
            if part==b'\n':return bytes(data)
            data.extend(part)
    raise PlanError('MOCK_ISOLATED_OUTPUT_LIMIT')


def _audit(raw):
    try:
        audit=json.loads(raw,object_pairs_hook=_unique)
        verify_mock_audit(*context(),1001,audit)
        _require(audit==fixed_audit(),'MOCK_ISOLATED_AUDIT_MISMATCH')
        return audit
    except (ValueError,TypeError,UnicodeError,RecursionError) as exc:
        raise PlanError('MOCK_ISOLATED_AUDIT_MISMATCH') from None


def _cleanup(child):
    try:
        if child.poll() is None:child.kill()
        child.wait(timeout=2)
        _require(child.poll() is not None,'MOCK_ISOLATED_CLEANUP_UNCERTAIN')
    except Exception:
        raise PlanError('MOCK_ISOLATED_CLEANUP_UNCERTAIN') from None
    finally:
        child.stdout.close()


def _trial(cancelled,timeout_seconds,restricted):
    # The unrestricted branch is a private QA control only; execute_isolated
    # always passes True, and never retries or calls this branch on failure.
    parent=net._snapshot(os.getpid())
    syscall_parent=syscall_boundary.observe(os.getpid()) if restricted else None
    with recovery.workspace() as root:
        for group in ('allowed','outside'):
            (root/group).mkdir(mode=0o700)
            for op in ('read','write'):
                f=root/group/f'{op}.bin';f.write_bytes(b'A');f.chmod(0o600)
        read_fd,write_fd=os.pipe();child=None
        deadline=time.monotonic()+timeout_seconds
        try:
            command=[sys.executable,'-I','-S','-B',str(WORKER),str(read_fd),'restricted' if restricted else 'control',str(os.getpid())]
            if restricted:command=[str(net.UNSHARE),'--user','--map-current-user','--net','--',*command]
            _checkpoint(cancelled,deadline)
            child=subprocess.Popen(command,cwd=root,env=_environment(root),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True,pass_fds=(read_fd,),shell=False,bufsize=0)
            expected_fds=fd_boundary.expected_handles(read_fd,write_fd,child.stdout.fileno())
            os.close(read_fd);read_fd=None
            _require(_line(child.stdout,cancelled,deadline,64)==b'CP_ISOLATED_MOCK_READY_V2','MOCK_ISOLATED_PROTOCOL')
            fds_before=fd_boundary.observe_child(child,expected_fds)
            before=net._snapshot(child.pid)
            limits_before=limits.observe(child.pid)
            syscall_before=syscall_boundary.observe(child.pid) if restricted else None
            net._compare(parent,before,before,restricted,os.getpid(),os.geteuid())
            _checkpoint(cancelled,deadline);os.write(write_fd,b'G')
            abi=combined._file_evidence(_line(child.stdout,cancelled,deadline,2048),restricted)
            audit=_audit(_line(child.stdout,cancelled,deadline,8192))
            _require(_line(child.stdout,cancelled,deadline,64)==b'CP_MOCK_LIFETIME_ARMED','MOCK_ISOLATED_LIFETIME_PROTOCOL')
            fds_evidence=fd_boundary.verify(fds_before,fd_boundary.observe_child(child,expected_fds))
            after=net._snapshot(child.pid)
            limits_after=limits.observe(child.pid)
            syscall_evidence=syscall_boundary.verify(syscall_parent,syscall_before,syscall_boundary.observe(child.pid)) if restricted else None
            _require(limits_before==limits_after,'MOCK_ISOLATED_RESOURCE_LIMIT_CHANGED')
            network=net._compare(parent,before,after,restricted,os.getpid(),os.geteuid())
            _require(combined._effects(root,restricted),'MOCK_ISOLATED_FILE_EFFECTS')
            _checkpoint(cancelled,deadline);os.write(write_fd,b'X')
            while child.poll() is None:
                try:child.wait(timeout=min(.05,_checkpoint(cancelled,deadline)))
                except subprocess.TimeoutExpired:continue
            _checkpoint(cancelled,deadline)
            os.set_blocking(child.stdout.fileno(),False)
            _require(child.returncode==0 and child.stdout.read(1)==b'','MOCK_ISOLATED_CHILD_REJECTED')
            return audit,dict(network=network,landlock_abi=abi,parent_file_effects_verified=True,resource_limits=limits_after,resource_observations=2,parent_lifetime_confirmations=2,syscall_boundary=syscall_evidence,fd_boundary=fds_evidence)
        finally:
            if read_fd is not None:os.close(read_fd)
            os.close(write_fd)
            if child is not None:_cleanup(child)


def execute_isolated(root,cancelled,*,timeout_seconds=5):
    _require(sys.platform.startswith('linux') and os.geteuid()!=0,'MOCK_ISOLATED_NONROOT_REQUIRED')
    _require(type(cancelled) is threading.Event and type(timeout_seconds) in (int,float) and .01<=timeout_seconds<=10,'MOCK_ISOLATED_INPUT_INVALID')
    _require(not cancelled.is_set(),'MOCK_ISOLATED_CANCELLED')
    with run_lock.own(root):
        _require(not cancelled.is_set(),'MOCK_ISOLATED_CANCELLED')
        return _execute_owned(root,cancelled,timeout_seconds)


class _DurableCancellation:
    # Fixed synthetic receipt only. Final FINISH is serialized with revocation
    # by the ledger lock, even between polling checkpoints.
    def __init__(self, root, event):
        self.root, self.event = root, event
        self.next_poll = 0

    def is_set(self):
        now = time.monotonic()
        if now >= self.next_poll:
            if revocation_requested(self.root, *context()):
                raise PlanError('MOCK_ISOLATED_REVOCATION_REQUESTED')
            self.next_poll = now + .05
        return self.event.is_set()


def _execute_owned(root,cancelled,timeout_seconds):
    reviewed_audit_sha256=review_fixed()
    _require(not cancelled.is_set(),'MOCK_ISOLATED_CANCELLED')
    p,r,i=context();transition(root,p,r,i,1001,'CLAIM')
    try:
        with recovery.bind(root):
            audit,boundary=_trial(_DurableCancellation(root,cancelled),timeout_seconds,True)
        _require(_digest(audit)==reviewed_audit_sha256,'MOCK_FIXED_CONTRACT_AUDIT_MISMATCH')
        _require(not cancelled.is_set(),'MOCK_ISOLATED_CANCELLED')
    except BaseException as exc:
        if isinstance(exc,PlanError) and str(exc) in ('MOCK_ISOLATED_CLEANUP_UNCERTAIN','MOCK_ISOLATED_REVOCATION_REQUESTED'):raise
        try:transition(root,p,r,i,1001,'ABANDON')
        except Exception:raise PlanError('MOCK_ISOLATED_TERMINAL_UNCERTAIN') from None
        if isinstance(exc,PlanError) and str(exc) in ('MOCK_ISOLATED_CANCELLED','MOCK_ISOLATED_TIMEOUT'):raise
        if isinstance(exc,Exception):raise PlanError('MOCK_ISOLATED_BOUNDARY_NOT_VERIFIED') from None
        raise
    try:
        record=transition(root,p,r,i,1002,'FINISH',audit=audit)
        _require(record['state']=='FINISHED' and record['audit_sha256']==_digest(audit),'MOCK_ISOLATED_TERMINAL_UNCERTAIN')
    except Exception:raise PlanError('MOCK_ISOLATED_TERMINAL_UNCERTAIN') from None
    return dict(schema='cloudpath-mock-isolated-v1',status='SYNTHETIC_ISOLATED_PARTIAL_PASS',ledger_state='FINISHED',audit_sha256=record['audit_sha256'],boundary=boundary,direct_child_reaped=True,offline_contract_review='FIXED_SYNTHETIC_CONSISTENT',actual_dispatch=False,live_admission='DENIED',product_gate='OPEN')
