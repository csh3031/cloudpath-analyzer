"""Fixed synthetic workload for the independent Linux namespace probe only."""
import os
from pathlib import Path
import sys


def main():
    if (len(sys.argv) != 2 or not sys.platform.startswith('linux') or os.geteuid() == 0
            or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)):
        return 2
    fd = int(sys.argv[1])
    if fd < 3:
        return 2
    # The parent passes only a dedicated, one-way control pipe. No user data.
    with os.fdopen(fd, 'rb', buffering=0) as control:
        print('CP_NAMESPACE_READY_V1', flush=True)
        if control.read(1) != b'G':
            return 2
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from scripts.collector_mock_process_worker import main as fixed_workload
        sys.argv = [sys.argv[0]]
        result = fixed_workload()
        sys.stdout.flush()
        if result != 0 or control.read(1) != b'X':
            return 2
        return 0


if __name__ == '__main__':
    try:
        status = main()
    except Exception:
        status = 2
    sys.exit(status)
