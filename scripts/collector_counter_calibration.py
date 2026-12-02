"""Independent procfs counter calibration in a disposable loopback-only namespace.
QA only, not Collector/Analyzer runtime. No external destination, raw socket,
credentials, user command, or host network configuration change.
"""
import hashlib
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

IP = Path('/usr/sbin/ip')


def _gate_matches(message, own_net, own_user):
    m = re.fullmatch(rb"G net:\[(\d+)\] user:\[(\d+)\]\n", message)
    return bool(m and own_net != "net:[" + m[1].decode() + "]" and own_user != "user:[" + m[2].decode() + "]")


def _worker(fd):
    # No traffic or interface configuration until both independent checks pass.
    if not sys.platform.startswith('linux') or os.geteuid() == 0 or fd < 3:
        return 2
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        return 2
    if set(n for _, n in socket.if_nameindex()) != {'lo'}:
        return 2
    with os.fdopen(fd, 'rb', buffering=0) as gate:
        print('CP_COUNTER_READY_V1', flush=True)
        # Parent verifies procfs identity before sending its namespace IDs.
        # A child in a new user namespace may not read its parent's ns links.
        if not _gate_matches(gate.readline(96), os.readlink('/proc/self/ns/net'), os.readlink('/proc/self/ns/user')):
            return 2
        # Fixed command only in this verified disposable namespace.
        p = subprocess.run([str(IP), 'link', 'set', 'dev', 'lo', 'up'],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=3, check=False)
        if p.returncode:
            print('CP_COUNTER_UNAVAILABLE_V1', flush=True)
            return 2
        if set(n for _, n in socket.if_nameindex()) != {'lo'}:
            return 2
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(('127.0.0.1', 0))
            receiver.settimeout(2)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(b'CP-QA-COUNTER', receiver.getsockname())
                data, address = receiver.recvfrom(64)
                if data != b'CP-QA-COUNTER' or address[0] != '127.0.0.1':
                    return 2
        print('CP_COUNTER_DONE_V1', flush=True)
        return 0 if gate.read(1) == b'X' else 2


def _delta(parent, before, after, parent_pid, uid):
    from scripts import collector_namespace_probe as net
    net._compare(parent, before, before, True, parent_pid, uid)
    if after['ppid'] != parent_pid or after['uids'] != (uid,) * 4:
        raise net.Violation('CHILD_IDENTITY_MISMATCH')
    if any(after[n] != before[n] for n in ('net', 'user')):
        raise net.Violation('NAMESPACE_CHANGED')
    if set(after['interfaces']) != {'lo'}:
        raise net.Violation('UNEXPECTED_INTERFACE')
    rx, tx = after['interfaces']['lo'][1], after['interfaces']['lo'][9]
    if rx <= 0 or tx <= 0:
        raise net.Violation('COUNTER_POSITIVE_CONTROL_MISSING')
    return {'isolated_loopback_only': True, 'before_rx_packets': 0,
            'before_tx_packets': 0, 'after_rx_packets': rx, 'after_tx_packets': tx}


def run_probe():
    from scripts import collector_namespace_probe as net
    from scripts.collector_mock_process import _environment
    r = {'schema': 'cloudpath-counter-calibration-v1', 'status': 'NOT_VERIFIED',
         'reason': None, 'counters': None, 'scope': 'DISPOSABLE_LOOPBACK_QA_ONLY',
         'actual_aws': False, 'collector_traffic': False, 'syscall_observation': 'NOT_PERFORMED',
         'packet_capture': 'NOT_PERFORMED', 'release_approval': 'PENDING'}
    try:
        if not sys.platform.startswith('linux') or os.geteuid() == 0:
            raise net.Unavailable('NONROOT_LINUX_REQUIRED')
        if not net.UNSHARE.is_file() or not IP.is_file():
            raise net.Unavailable('LOCAL_TOOL_UNAVAILABLE')
        r['tool_sha256'] = {n: hashlib.sha256(p.read_bytes()).hexdigest() for n, p in [('unshare', net.UNSHARE), ('ip', IP)]}
        r['source_sha256'] = {n: hashlib.sha256(Path(__file__).with_name(n).read_bytes()).hexdigest() for n in ('collector_counter_calibration.py', 'collector_namespace_probe.py', 'collector_mock_process.py')}
        parent = net._snapshot(os.getpid())
        with tempfile.TemporaryDirectory(prefix='cp-counter-qa-') as scratch:
            read_fd, write_fd = os.pipe()
            proc = None
            try:
                command = [str(net.UNSHARE), '--user', '--map-current-user', '--net', '--', sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--worker', str(read_fd)]
                deadline = time.monotonic() + net.TIMEOUT
                proc = subprocess.Popen(command, cwd=scratch, env=_environment(scratch), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True, pass_fds=(read_fd,), shell=False, bufsize=0)
                os.close(read_fd); read_fd = None
                if net._line(proc.stdout, deadline, 64) != b'CP_COUNTER_READY_V1':
                    raise net.Violation('WORKER_PROTOCOL_MISMATCH')
                before = net._snapshot(proc.pid)
                net._compare(parent, before, before, True, os.getpid(), os.geteuid())
                os.write(write_fd, ('G ' + parent['net'] + ' ' + parent['user'] + '\n').encode('ascii'))
                response = net._line(proc.stdout, deadline, 64)
                if response == b'CP_COUNTER_UNAVAILABLE_V1':
                    raise net.Unavailable('ISOLATED_LOOPBACK_SETUP_UNAVAILABLE')
                if response != b'CP_COUNTER_DONE_V1':
                    raise net.Violation('WORKER_PROTOCOL_MISMATCH')
                after = net._snapshot(proc.pid)
                r['counters'] = _delta(parent, before, after, os.getpid(), os.geteuid())
                os.write(write_fd, b'X')
                if proc.wait(timeout=max(0.01, deadline-time.monotonic())) != 0 or proc.stdout.read(1):
                    raise net.Violation('WORKER_EXIT_MISMATCH')
                r['status'] = 'COUNTER_CALIBRATION_PASS'
            finally:
                if read_fd is not None: os.close(read_fd)
                os.close(write_fd)
                if proc is not None:
                    if proc.poll() is None: proc.kill(); proc.wait()
                    proc.stdout.close()
    except net.Violation as e:
        r.update(status='FAIL', reason=str(e))
    except net.Unavailable as e:
        r['reason'] = str(e)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        r['reason'] = 'LOCAL_EXECUTION_UNAVAILABLE'
    return r


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--worker':
        try: code = _worker(int(sys.argv[2]))
        except (OSError, ValueError, subprocess.TimeoutExpired): code = 2
        sys.exit(code)
    if len(sys.argv) != 1: sys.exit(2)
    result = run_probe()
    print(json.dumps(result, sort_keys=True))
    sys.exit(0 if result['status'] == 'COUNTER_CALIBRATION_PASS' else 2)
