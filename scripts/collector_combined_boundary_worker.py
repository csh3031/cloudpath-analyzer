"""Fixed trusted worker for combined synthetic boundary trial only."""
import json
import os
from pathlib import Path
import sys


def main():
    if len(sys.argv)!=3 or sys.argv[2] not in ('control','restricted') or not sys.platform.startswith('linux') or os.geteuid()==0 or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        return 2
    fd=int(sys.argv[1]); restricted=sys.argv[2]=='restricted'
    if fd<3: return 2
    cwd=Path.cwd()
    if cwd.parent!=Path('/tmp').resolve() or not cwd.name.startswith('cp-combined-fixture-') or cwd.stat().st_uid!=os.geteuid() or cwd.stat().st_mode&0o777!=0o700 or set(p.name for p in cwd.iterdir())!={'allowed','outside'}:
        return 2
    for group in ('allowed','outside'):
        d=cwd/group
        if d.is_symlink() or not d.is_dir() or d.stat().st_uid!=os.geteuid() or d.stat().st_mode&0o777!=0o700 or set(p.name for p in d.iterdir())!={'read.bin','write.bin'}:
            return 2
        for p in d.iterdir():
            if p.is_symlink() or not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_uid!=os.geteuid() or p.stat().st_mode&0o777!=0o600 or p.stat().st_size!=1 or p.read_bytes()!=b'A':
                return 2
    # Preload the trusted mock modules before the child restricts file reads.
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    from scripts import collector_file_boundary_probe as files
    from scripts.collector_mock_process_worker import main as workload
    from scripts import collector_mock_process, collector_plan, collector_mock_admission
    with os.fdopen(fd,'rb',buffering=0) as control:
        print('CP_COMBINED_READY_V1',flush=True)
        if control.read(1)!=b'G': return 2
        if files._worker(restricted)!=0:
            sys.stdout.flush();return 2
        sys.stdout.flush()
        sys.argv=[sys.argv[0]]
        if workload()!=0: return 2
        sys.stdout.flush()
        return 0 if control.read(1)==b'X' else 2


if __name__=='__main__':
    try: code=main()
    except Exception: code=2
    sys.exit(code)
