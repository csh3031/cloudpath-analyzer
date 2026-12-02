"""Parent-side snapshots of the fixed synthetic child's four expected handles.
No target names, inode numbers or file contents are exported. Not continuous monitoring.
"""
import os
from pathlib import Path
import stat


def identity(info):
    return (stat.S_IFMT(info.st_mode), info.st_dev, info.st_ino, info.st_rdev)


def _require(ok):
    if not ok:
        raise RuntimeError('MOCK_FD_BOUNDARY_NOT_VERIFIED')


def expected_handles(control_fd, control_write_fd, output_read_fd):
    _require(type(control_fd) is int and control_fd >= 3)
    null = identity(os.stat('/dev/null'))
    control = identity(os.fstat(control_write_fd))
    output = identity(os.fstat(output_read_fd))
    _require(null[0] == stat.S_IFCHR and control[0] == output[0] == stat.S_IFIFO and control != output)
    return {0: (null, (os.O_RDONLY, os.O_RDWR)),
            1: (output, (os.O_WRONLY,)),
            2: (null, (os.O_WRONLY, os.O_RDWR)),
            control_fd: (control, (os.O_RDONLY,))}


def access_mode(text):
    lines = [line.partition(':')[2].strip() for line in text.splitlines() if line.startswith('flags:')]
    _require(len(lines) == 1 and 0 < len(lines[0]) <= 16 and all(c in '01234567' for c in lines[0]))
    flags = int(lines[0], 8)
    _require(not flags & getattr(os, 'O_PATH', 0))
    mode = flags & os.O_ACCMODE
    _require(mode in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR))
    return mode


def _numbers(path):
    names = [p.name for p in path.iterdir()]
    _require(len(names) <= 64 and all(n.isascii() and n.isdecimal() and len(n) <= 5 and str(int(n)) == n for n in names))
    return {int(n) for n in names}


def observe_child(child, expected):
    """Only observe a live directly owned Popen child at the protocol barrier."""
    _require(child.poll() is None and type(child.pid) is int and child.pid > 0)
    proc = Path('/proc') / str(child.pid)
    try:
        _require(_numbers(proc/'fd') == set(expected))
        _require(_numbers(proc/'fdinfo') == set(expected))
        result = {}
        for fd, (wanted, modes) in expected.items():
            observed = identity((proc/'fd'/str(fd)).stat())
            mode = access_mode((proc/'fdinfo'/str(fd)).read_text(encoding='ascii'))
            _require(observed == wanted and mode in modes)
            result[fd] = (observed, mode)
        _require(_numbers(proc/'fd') == set(expected) and child.poll() is None)
        return result
    except (OSError, ValueError, UnicodeError):
        raise RuntimeError('MOCK_FD_BOUNDARY_NOT_VERIFIED') from None


def verify(before, after):
    _require(len(before) == 4 and before == after)
    return {'observations':2,'handle_count':4,'scope':'EXPECTED_HANDLES_AT_PROTOCOL_BARRIERS_ONLY'}
