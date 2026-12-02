"""Fixed offline worker only. Selected syscall denial, not a general sandbox."""
import ctypes
import errno
import json
import os
import platform
import socket
import subprocess
import sys
from pathlib import Path

DENIED = ('socket', 'socketpair', 'connect', 'bind', 'listen', 'accept', 'accept4',
          'sendto', 'sendmsg', 'sendmmsg', 'recvfrom', 'recvmsg', 'recvmmsg',
          'clone', 'clone3', 'fork', 'vfork', 'execve', 'execveat',
          'io_uring_setup', 'io_uring_enter', 'io_uring_register')


def install():
    # Narrow native x86_64 support; never relax a pre-existing filter.
    if sys.platform != 'linux' or platform.machine() != 'x86_64' or os.geteuid() == 0:
        raise RuntimeError('MOCK_SYSCALL_ENVIRONMENT_UNSUPPORTED')
    lib = ctypes.CDLL('libseccomp.so.2')
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError('MOCK_SYSCALL_INIT_FAILED')
    try:
        for name in DENIED:
            nr = lib.seccomp_syscall_resolve_name(name.encode('ascii'))
            if nr < 0 or lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, nr, 0) != 0:
                raise RuntimeError('MOCK_SYSCALL_RULE_FAILED')
        if lib.seccomp_load(ctx) != 0:
            raise RuntimeError('MOCK_SYSCALL_LOAD_FAILED')
    finally:
        lib.seccomp_release(ctx)


def parse_status(text):
    keys = ('NoNewPrivs', 'Seccomp', 'Seccomp_filters')
    result = {}
    for key in keys:
        values = [line.split(':', 1)[1].strip() for line in text.splitlines() if line.startswith(key + ':')]
        if len(values) != 1 or not values[0].isascii() or not values[0].isdigit() or len(values[0]) > 9:
            raise RuntimeError('MOCK_SYSCALL_STATUS_INVALID')
        result[key] = int(values[0])
    if result['NoNewPrivs'] not in (0, 1) or result['Seccomp'] not in (0, 2) or (result['Seccomp'] == 0) != (result['Seccomp_filters'] == 0):
        raise RuntimeError('MOCK_SYSCALL_STATUS_INVALID')
    return result


def observe(pid):
    if type(pid) is not int or pid <= 0:
        raise RuntimeError('MOCK_SYSCALL_PID_INVALID')
    return parse_status((Path('/proc') / str(pid) / 'status').read_text(encoding='ascii'))


def verify(parent, before, after):
    if before != after or before['NoNewPrivs'] != 1 or before['Seccomp'] != 2 or before['Seccomp_filters'] != parent['Seccomp_filters'] + 1:
        raise RuntimeError('MOCK_SYSCALL_FILTER_NOT_VERIFIED')
    return {'mode': 2, 'no_new_privs': 1, 'added_filters': 1, 'observations': 2,
            'scope': 'SELECTED_SYSCALL_DENIAL_ONLY'}


def sample():
    """No connection, no data transfer, only a disposable local socket and child."""
    out = {}
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
            out['socket'] = 'ALLOWED'
    except OSError as e:
        out['socket'] = 'DENIED' if e.errno == errno.EPERM else 'ERROR'
    try:
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        out['fork'] = 'ALLOWED' if status == 0 else 'ERROR'
    except OSError as e:
        out['fork'] = 'DENIED' if e.errno == errno.EPERM else 'ERROR'
    return out


def calibrate():
    # Fixed disposable child only; never apply the filter to the parent or host.
    results = []
    for mode in ('control', 'restricted'):
        p = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), mode],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env={'LC_ALL':'C','TZ':'UTC'}, timeout=8, check=False)
        if p.returncode or p.stderr or len(p.stdout) > 4096:
            raise RuntimeError('MOCK_SYSCALL_CALIBRATION_UNAVAILABLE')
        results.append(json.loads(p.stdout))
    control, restricted = results
    if control != {'socket':'ALLOWED','fork':'ALLOWED'} or restricted != {'socket':'DENIED','fork':'DENIED'}:
        raise RuntimeError('MOCK_SYSCALL_CALIBRATION_FAILED')
    return {'status':'SELECTED_SYSCALL_CALIBRATION_PASS','control':control,'restricted':restricted,
            'actual_dispatch':False,'product_gate':'OPEN'}


if __name__ == '__main__':
    if (sys.argv[1:] not in (['control'], ['restricted']) or os.geteuid() == 0 or
            not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)):
        sys.exit(2)
    if sys.argv[1] == 'restricted':
        install()
    print(json.dumps(sample(), sort_keys=True), flush=True)
