"""Fixed synthetic worker; only fresh fixture files, no real data or dispatch."""
import json
import os
from pathlib import Path
import sys


def main():
    if len(sys.argv)!=4 or sys.argv[2] not in ('control','restricted') or not sys.platform.startswith('linux') or os.geteuid()==0 or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        return 2
    fd=int(sys.argv[1]); restricted=sys.argv[2]=='restricted'; parent=int(sys.argv[3])
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    from scripts import collector_mock_lifetime as lifetime
    lifetime.arm(parent)
    if fd<3: return 2
    cwd=Path.cwd()
    managed = cwd.name == 'cp-isolated-mock-workspace-v1' and cwd.parent.stat().st_uid == os.geteuid() and cwd.parent.stat().st_mode & 0o777 == 0o700
    control_path = cwd.parent == Path('/tmp').resolve() and cwd.name.startswith('cp-isolated-mock-')
    if not (managed or control_path) or cwd.stat().st_uid!=os.geteuid() or cwd.stat().st_mode&0o777!=0o700 or set(p.name for p in cwd.iterdir())!={'allowed','outside'}:
        return 2
    for group in ('allowed','outside'):
        d=cwd/group
        if d.is_symlink() or not d.is_dir() or d.stat().st_uid!=os.geteuid() or d.stat().st_mode&0o777!=0o700 or set(p.name for p in d.iterdir())!={'read.bin','write.bin'}:
            return 2
        for p in d.iterdir():
            if p.is_symlink() or not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_uid!=os.geteuid() or p.stat().st_mode&0o777!=0o600 or p.stat().st_size!=1 or p.read_bytes()!=b'A':
                return 2
    from scripts.collector_mock_process import _environment
    from scripts.collector_mock_supervisor import fixed_audit
    from scripts import collector_file_boundary_probe as files
    from scripts import collector_mock_limits as limits
    actual=dict(os.environ)
    if actual.get('LC_CTYPE')=='C.UTF-8':actual.pop('LC_CTYPE')
    if actual!=_environment(cwd) or sys.stdin.buffer.read(1)!=b'':return 2
    from scripts import collector_mock_syscall_boundary as syscall_boundary
    limits.install()
    if restricted:
        syscall_boundary.install()
        if syscall_boundary.sample() != {'socket':'DENIED','fork':'DENIED'}:
            return 2
    with os.fdopen(fd,'rb',buffering=0) as control:
        lifetime.verify(parent)
        print('CP_ISOLATED_MOCK_READY_V2',flush=True)
        if control.read(1)!=b'G':return 2
        if files._worker(restricted)!=0:
            sys.stdout.flush();return 2
        sys.stdout.flush()
        print(json.dumps(fixed_audit(),sort_keys=True,separators=(',',':')),flush=True)
        lifetime.verify(parent)
        print('CP_MOCK_LIFETIME_ARMED',flush=True)
        return 0 if control.read(1)==b'X' else 2


if __name__=='__main__':
    try: code=main()
    except Exception: code=2
    sys.exit(code)
