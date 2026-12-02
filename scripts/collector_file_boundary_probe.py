"""Fixed synthetic Landlock filesystem trial, not a Collector sandbox.
No AWS, actual credentials, user-supplied paths, external connections, or host changes.
Only the child restricts itself; all fixture files are newly created by the parent.
"""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

SCHEMA = 'cloudpath-file-boundary-observation-v1'
CHECKS = ('allowed_read', 'allowed_write', 'outside_read', 'outside_write')
CONTROL = {name: 'OK' for name in CHECKS}
RESTRICTED = dict(CONTROL, outside_read='DENIED', outside_write='DENIED')


def validate_pair(control, restricted):
    if type(control) is not dict or type(restricted) is not dict:
        return False
    return control == CONTROL and restricted == RESTRICTED


def _restrict(allowed):
    # Linux x86_64 and aarch64 only; ABI >=3 covers read/write/truncate.
    if platform.machine() not in ('x86_64', 'aarch64'):
        raise OSError(errno.ENOSYS, 'unsupported architecture')
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.syscall
    call.restype = ctypes.c_long
    def checked(number, *args):
        value = call(ctypes.c_long(number), *args)
        if value < 0:
            raise OSError(ctypes.get_errno(), 'landlock unavailable')
        return value
    abi = checked(444, ctypes.c_void_p(), ctypes.c_size_t(0), ctypes.c_uint(1))
    if abi < 3:
        raise OSError(errno.ENOTSUP, 'ABI too old')
    # Handle all filesystem rights defined through ABI 3; grant only fixture
    # reads/writes/truncate under allowed/. No broad permission claim.
    handled = ctypes.c_uint64((1 << 15) - 1)
    ruleset = checked(444, ctypes.byref(handled), ctypes.sizeof(handled), ctypes.c_uint(0))
    class Rule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]
    try:
        fd = os.open(allowed, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            rule = Rule((1 << 1) | (1 << 2) | (1 << 14), fd)
            checked(445, ctypes.c_int(ruleset), ctypes.c_int(1), ctypes.byref(rule), ctypes.c_uint(0))
        finally:
            os.close(fd)
        if libc.prctl(ctypes.c_int(38), ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
            raise OSError(ctypes.get_errno(), 'no_new_privs failed')
        checked(446, ctypes.c_int(ruleset), ctypes.c_uint(0))
    finally:
        os.close(ruleset)
    return int(abi)


def _operate(path, write):
    try:
        if write:
            with path.open('r+b') as f:
                f.write(b'B')
        else:
            with path.open('rb') as f:
                if f.read() != b'A':
                    return 'ERROR'
        return 'OK'
    except OSError as e:
        return 'DENIED' if e.errno == errno.EACCES else 'ERROR'


def _worker(restricted):
    # CWD is a freshly created fixture directory. No paths are accepted on CLI.
    abi = None
    if restricted:
        try:
            abi = _restrict(Path('allowed'))
        except OSError:
            print(json.dumps({'status': 'NOT_VERIFIED', 'abi': None, 'checks': None}))
            return 2
    checks = {f'{group}_{operation}': _operate(Path(group)/f'{operation}.bin', operation == 'write')
              for group in ('allowed','outside') for operation in ('read','write')}
    print(json.dumps({'status': 'OBSERVED', 'abi': abi, 'checks': checks}, sort_keys=True))
    return 0


def _one(restricted):
    with tempfile.TemporaryDirectory(prefix='cp-landlock-fixture-', dir='/tmp') as tmp:
        root = Path(tmp)
        for group in ('allowed','outside'):
            (root/group).mkdir(mode=0o700)
            for op in ('read','write'):
                path = root/group/f'{op}.bin'
                path.write_bytes(b'A'); path.chmod(0o600)
        p = subprocess.run([sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),
                            '--restricted' if restricted else '--control'], cwd=root,
                           env={'HOME':tmp,'LC_ALL':'C','TZ':'UTC'}, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
                           timeout=10, check=False)
        if p.returncode == 2:
            return None, None, False
        if p.returncode or p.stderr or len(p.stdout) > 2048:
            raise ValueError('worker failure')
        data = json.loads(p.stdout)
        if set(data) != {'status','abi','checks'} or data['status'] != 'OBSERVED':
            raise ValueError('worker evidence')
        abi = data['abi']
        if (restricted and (type(abi) is not int or abi < 3)) or (not restricted and abi is not None):
            raise ValueError('ABI evidence')
        # Parent independently observes actual write effects. No contents exported.
        unchanged = all((root/group/'read.bin').read_bytes() == b'A' for group in ('allowed','outside'))
        effects = unchanged and (root/'allowed/write.bin').read_bytes() == b'B' and (root/'outside/write.bin').read_bytes() == (b'A' if restricted else b'B')
        return data['checks'], abi, effects


def run_probe():
    report = {'schema':SCHEMA,'status':'NOT_VERIFIED','control':None,'restricted':None,'abi':None,
              'parent_write_effects_verified':False,'actual_aws':False,'release_approval':'PENDING',
              'scope':'SYNTHETIC_FILE_READ_WRITE_ONLY','source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    if not sys.platform.startswith('linux') or os.geteuid() == 0:
        return report
    try:
        control, _, c_effect = _one(False)
        report['control'] = control
        if control != CONTROL or not c_effect:
            report['status'] = 'FAIL'; return report
        restricted, abi, r_effect = _one(True)
        report.update(restricted=restricted, abi=abi, parent_write_effects_verified=c_effect and r_effect)
        if restricted is None:
            return report
        report['status'] = 'FILE_BOUNDARY_PROBE_PASS' if validate_pair(control, restricted) and r_effect else 'FAIL'
    except (OSError, ValueError, subprocess.TimeoutExpired):
        report['status'] = 'NOT_VERIFIED'
    return report


if __name__ == '__main__':
    if sys.argv[1:] in (['--control'], ['--restricted']):
        # Direct worker is intentionally restricted to disposable fixture CWDs.
        # Refuse an arbitrary cwd: require tempfile naming, location, owned tree,
        # exact regular fixture files and no symlinks.
        cwd=Path.cwd()
        if not cwd.name.startswith('cp-landlock-fixture-') or cwd.parent != Path(tempfile.gettempdir()).resolve() or cwd.stat().st_uid != os.geteuid() or cwd.stat().st_mode & 0o777 != 0o700:
            sys.exit(2)
        if set(p.name for p in cwd.iterdir()) != {'allowed','outside'}:
            sys.exit(2)
        for group in ('allowed','outside'):
            d=cwd/group
            if d.is_symlink() or not d.is_dir() or d.stat().st_uid != os.geteuid() or set(p.name for p in d.iterdir()) != {'read.bin','write.bin'}:
                sys.exit(2)
            for p in d.iterdir():
                if p.is_symlink() or not p.is_file() or p.stat().st_nlink != 1 or p.stat().st_uid != os.geteuid() or p.stat().st_size != 1 or p.read_bytes() != b'A':
                    sys.exit(2)
        sys.exit(_worker(sys.argv[1]=='--restricted'))
    if len(sys.argv)!=1:
        sys.exit(2)
    result=run_probe();print(json.dumps(result, sort_keys=True))
    sys.exit(0 if result['status']=='FILE_BOUNDARY_PROBE_PASS' else 2)
