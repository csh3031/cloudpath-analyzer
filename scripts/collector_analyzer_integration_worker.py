"""Fixed offline analysis child; aggregate output only."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.collector_analyzer_integration import MAX_SNAPSHOT, _summary, _encode


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_SNAPSHOT + 1)
        sys.stdout.buffer.write(_encode(_summary(raw)))
        return 0
    except Exception:
        return 1


if __name__ == '__main__':
    sys.exit(main())
