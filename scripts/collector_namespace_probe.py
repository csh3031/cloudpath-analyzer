"""Independent parent-side Linux network-namespace observation of a fixed mock.

No AWS, credentials, external destination, network packet test, arbitrary command,
privileged host change, or installation. This is a partial synthetic measurement,
not a sandbox for untrusted code and not a SEC/S8/SEC-UV release verdict.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import tempfile
import time

from scripts.collector_mock_process import _environment, _verify_child

WORKER = Path(__file__).resolve().with_name('collector_namespace_worker.py')
UNSHARE = Path('/usr/bin/unshare')
TIMEOUT = 10


class Unavailable(Exception):
    pass


class Violation(Exception):
    pass


def _interfaces(text):
    """Read Linux /proc/PID/net/dev, reject missing/malformed counters."""
    lines = text.splitlines()
    if len(lines) < 3 or 'Receive' not in lines[0] or 'Transmit' not in lines[0]:
        raise Unavailable('PROC_COUNTERS_UNAVAILABLE')
    result = {}
    for line in lines[2:]:
        name, sep, values = line.rpartition(':')
        name = name.strip()
        fields = values.split()
        if (not sep or not name or name in result or len(fields) != 16
                or any(not re.fullmatch(r'[0-9]+', f) for f in fields)):
            raise Unavailable('PROC_COUNTERS_UNAVAILABLE')
        result[name] = tuple(int(f) for f in fields)
    if not result:
        raise Unavailable('PROC_COUNTERS_UNAVAILABLE')
    return result


def _snapshot(pid):
    proc = Path('/proc') / str(pid)
    try:
        net = os.readlink(proc / 'ns/net')
        user = os.readlink(proc / 'ns/user')
        status = (proc / 'status').read_text(encoding='ascii')
        ppid = re.search(r'(?m)^PPid:\s*(\d+)$', status)
        uid = re.search(r'(?m)^Uid:\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$', status)
        if not re.fullmatch(r'net:\[\d+\]', net) or not re.fullmatch(r'user:\[\d+\]', user) or not ppid or not uid:
            raise Unavailable('PROC_IDENTITY_UNAVAILABLE')
        return {'net': net, 'user': user, 'ppid': int(ppid[1]), 'uids': tuple(int(x) for x in uid.groups()),
                'interfaces': _interfaces((proc / 'net/dev').read_text(encoding='ascii'))}
    except (OSError, UnicodeError, ValueError):
        raise Unavailable('PROC_OBSERVATION_UNAVAILABLE') from None


def _compare(parent, before, after, isolated, parent_pid, uid):
    for state in (before, after):
        if state['ppid'] != parent_pid or state['uids'] != (uid,) * 4:
            raise Violation('CHILD_IDENTITY_MISMATCH')
        if isolated:
            if state['net'] == parent['net'] or state['user'] == parent['user']:
                raise Violation('NAMESPACE_NOT_SEPARATE')
            if set(state['interfaces']) != {'lo'}:
                raise Violation('UNEXPECTED_INTERFACE')
            if any(state['interfaces']['lo']):
                raise Violation('NONZERO_NAMESPACE_COUNTERS')
        elif state['net'] != parent['net'] or state['user'] != parent['user']:
            raise Violation('CONTROL_NAMESPACE_MISMATCH')
    if before['net'] != after['net'] or before['user'] != after['user']:
        raise Violation('NAMESPACE_CHANGED')
    # Never publish raw namespace IDs, UIDs, interface names, paths or child JSON.
    return {'namespace_separate': isolated, 'same_host_uid': True,
            'observations': 2, 'only_loopback': True if isolated else None,
            'zero_interface_counters': True if isolated else None,
            'rx_packets_before': before['interfaces']['lo'][1] if isolated else None,
            'tx_packets_before': before['interfaces']['lo'][9] if isolated else None,
            'rx_packets_after': after['interfaces']['lo'][1] if isolated else None,
            'tx_packets_after': after['interfaces']['lo'][9] if isolated else None}


def _line(stream, deadline, limit):
    data = bytearray()
    with selectors.DefaultSelector() as sel:
        sel.register(stream, selectors.EVENT_READ)
        while len(data) <= limit:
            left = deadline - time.monotonic()
            if left <= 0 or not sel.select(left):
                raise Unavailable('CHILD_TIMEOUT')
            part = os.read(stream.fileno(), 1)
            if not part:
                raise Unavailable('CHILD_EARLY_EXIT')
            if part == b'\n':
                return bytes(data)
            data.extend(part)
    raise Violation('CHILD_OUTPUT_LIMIT')


def _run_one(parent, isolated):
    with tempfile.TemporaryDirectory(prefix='cp-namespace-probe-') as scratch:
        read_fd, write_fd = os.pipe()
        proc = None
        try:
            command = [sys.executable, '-I', '-S', '-B', str(WORKER), str(read_fd)]
            if isolated:
                command = [str(UNSHARE), '--user', '--map-current-user', '--net', '--', *command]
            deadline = time.monotonic() + TIMEOUT
            proc = subprocess.Popen(command, cwd=scratch, env=_environment(scratch), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True,
                                    pass_fds=(read_fd,), shell=False, bufsize=0)
            os.close(read_fd); read_fd = None
            if _line(proc.stdout, deadline, 64) != b'CP_NAMESPACE_READY_V1':
                raise Violation('CHILD_PROTOCOL_MISMATCH')
            before = _snapshot(proc.pid)
            # Never release the workload until the first boundary check passes.
            _compare(parent, before, before, isolated, os.getpid(), os.geteuid())
            os.write(write_fd, b'G')
            raw = _line(proc.stdout, deadline, 2048)
            try:
                child = json.loads(raw)
                if type(child) is not dict or child.get('pid') != proc.pid:
                    raise ValueError('pid')
                _verify_child(raw, os.getpid())
            except Exception:
                raise Violation('WORKLOAD_EVIDENCE_INVALID') from None
            after = _snapshot(proc.pid)
            result = _compare(parent, before, after, isolated, os.getpid(), os.geteuid())
            os.write(write_fd, b'X')
            if proc.wait(timeout=max(0.01, deadline-time.monotonic())) != 0:
                raise Violation('CHILD_EXIT_NONZERO')
            if proc.stdout.read(1):
                raise Violation('UNEXPECTED_CHILD_OUTPUT')
            return result
        except (OSError, subprocess.TimeoutExpired):
            raise Unavailable('LOCAL_EXECUTION_UNAVAILABLE') from None
        finally:
            if read_fd is not None:
                os.close(read_fd)
            os.close(write_fd)
            if proc is not None:
                if proc.poll() is None:
                    proc.kill(); proc.wait()
                proc.stdout.close()


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_probe():
    start = time.monotonic()
    result = {'schema': 'cloudpath-namespace-observation-v1', 'mode': 'SYNTHETIC_LINUX_ONLY',
              'started_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'status': 'NOT_VERIFIED', 'reason': None, 'control': None, 'isolated': None,
              'observer': 'PARENT_PROCFS', 'tool_sha256': None, 'source_sha256': None,
              'python_version': '.'.join(map(str, sys.version_info[:3])), 'kernel_release': None,
              'actual_aws': False, 'packet_positive_control': 'NOT_PERFORMED',
              'syscall_observation': 'NOT_PERFORMED', 'file_isolation': 'NOT_VERIFIED',
              'security_measurements': 'PARTIAL_ONLY', 'release_approval': 'PENDING'}
    try:
        if not sys.platform.startswith('linux') or os.geteuid() == 0:
            raise Unavailable('NONROOT_LINUX_REQUIRED')
        result['kernel_release'] = os.uname().release
        if not UNSHARE.is_file():
            raise Unavailable('UNSHARE_UNAVAILABLE')
        result['tool_sha256'] = _digest(UNSHARE)
        result['source_sha256'] = {name: _digest(WORKER.with_name(name)) for name in (
            'collector_namespace_probe.py', 'collector_namespace_worker.py',
            'collector_mock_process_worker.py', 'collector_mock_process.py')}
        parent = _snapshot(os.getpid())
        result['control'] = _run_one(parent, False)
        result['isolated'] = _run_one(parent, True)
        result['status'] = 'NAMESPACE_OBSERVATION_PASS'
    except Unavailable as e:
        result['reason'] = str(e)
    except Violation as e:
        result['status'] = 'FAIL'; result['reason'] = str(e)
    except (OSError, ValueError):
        result['reason'] = 'LOCAL_OBSERVER_UNAVAILABLE'
    result['elapsed_ms'] = round((time.monotonic()-start)*1000)
    return result


if __name__ == '__main__':
    if len(sys.argv) != 1:
        sys.exit(2)
    report = run_probe()
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    sys.exit(0 if report['status'] == 'NAMESPACE_OBSERVATION_PASS' else 2)
