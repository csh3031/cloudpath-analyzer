"""Fixed synthetic worker; no arguments, user data, credentials or network."""
import json
import os
from pathlib import Path
import sys


def main():
    if len(sys.argv)!=1 or not sys.platform.startswith('linux') or os.geteuid()==0:
        return 2
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        return 2
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    from scripts.collector_mock_process import _environment
    from scripts.collector_mock_supervisor import fixed_audit
    actual=dict(os.environ)
    if actual.get('LC_CTYPE')=='C.UTF-8':actual.pop('LC_CTYPE')
    cwd=Path.cwd(); s=cwd.stat()
    if actual!=_environment(cwd) or s.st_uid!=os.geteuid() or s.st_mode & 0o777!=0o700 or sys.stdin.buffer.read(1)!=b'':
        return 2
    print(json.dumps(fixed_audit(),sort_keys=True,separators=(',',':')))
    return 0


if __name__=='__main__':
    try: code=main()
    except Exception: code=2
    sys.exit(code)
