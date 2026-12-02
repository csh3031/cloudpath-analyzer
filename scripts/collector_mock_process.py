"""Fixed synthetic subprocess probe, not a sandbox or live Collector launcher.

Trusted local source/interpreter and OS are prerequisites. No user command,
credential, network endpoint, fixture, arbitrary path or output is accepted.
The child exercises the existing mock admission and returns aggregate evidence.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from scripts.collector_plan import PlanError

_ENV_KEYS = frozenset(('HOME', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'LC_ALL', 'TZ'))
_FLAGS = ('isolated_python', 'no_site', 'environment_allowlisted', 'scratch_cwd',
          'stdin_eof', 'mock_complete', 'audit_consistent')
_TIMEOUT_SECONDS = 10


def _environment(scratch):
    return {'HOME': str(scratch), 'XDG_CONFIG_HOME': str(scratch),
            'XDG_CACHE_HOME': str(scratch), 'LC_ALL': 'C', 'TZ': 'UTC'}


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('duplicate key')
        result[k] = v
    return result


def _verify_child(data, parent_pid):
    try:
        if type(data) is not bytes or not 1 <= len(data) <= 2048:
            raise ValueError('length')
        report = json.loads(data, object_pairs_hook=_unique)
        if type(report) is not dict or set(report) != {'schema', 'pid', 'ppid', 'checks', 'attempts'}:
            raise ValueError('shape')
        if report['schema'] != 'cloudpath-synthetic-child-v1':
            raise ValueError('schema')
        if (type(report['pid']) is not int or report['pid'] <= 0 or report['pid'] == parent_pid
                or type(report['ppid']) is not int or report['ppid'] != parent_pid):
            raise ValueError('process')
        checks = report['checks']
        if type(checks) is not dict or set(checks) != set(_FLAGS) or any(checks[k] is not True for k in _FLAGS):
            raise ValueError('checks')
        if type(report['attempts']) is not int or report['attempts'] != 1:
            raise ValueError('attempts')
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise PlanError('MOCK_CHILD_EVIDENCE_REJECTED') from None
    return {'schema': 'cloudpath-synthetic-process-probe-v1', 'mode': 'MOCK_ONLY',
            'status': 'PROCESS_PROBE_PASS', 'separate_child': True,
            'checks': dict(checks), 'attempts': 1, 'actual_dispatch': False,
            'os_isolation': 'NOT_VERIFIED', 'security_measurements': 'NOT_PERFORMED'}


def run_process_probe():
    """Execute only the fixed trusted sibling worker, with a fresh private cwd.

    This measures child process creation and its reported environment; no
    network/file-access confinement is imposed. Same UID and host privileges.
    Timeout kills the direct child via subprocess.run, not arbitrary descendants.
    Captured output is bounded by the trusted fixed worker, not an OS quota.
    """
    if not sys.platform.startswith('linux') or os.geteuid() == 0:
        raise PlanError('MOCK_PROCESS_NONROOT_LINUX_REQUIRED')
    worker = Path(__file__).resolve().with_name('collector_mock_process_worker.py')
    try:
        with tempfile.TemporaryDirectory(prefix='cp-mock-child-') as scratch:
            if (Path(scratch).stat().st_mode & 0o777) != 0o700:
                raise PlanError('MOCK_CHILD_SCRATCH_REJECTED')
            p = subprocess.run([sys.executable, '-I', '-S', '-B', str(worker)],
                               cwd=scratch, env=_environment(scratch), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               close_fds=True, shell=False, timeout=_TIMEOUT_SECONDS, check=False)
            if p.returncode != 0 or p.stderr != b'':
                raise PlanError('MOCK_CHILD_FAILED')
            result = _verify_child(p.stdout, os.getpid())
        return result
    except subprocess.TimeoutExpired:
        raise PlanError('MOCK_CHILD_TIMEOUT') from None
    except OSError:
        raise PlanError('MOCK_CHILD_OS_ERROR') from None
