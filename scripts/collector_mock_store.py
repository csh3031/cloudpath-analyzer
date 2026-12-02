"""Local Linux synthetic bundle writer; not a live Collector or OS isolation proof."""
import os
import stat
import sys
import uuid
from pathlib import Path

from scripts.collector_mock_bundle import build_mock_bundles


class StoreError(RuntimeError):
    """Fixed error codes; do not expose filesystem paths or bundle contents."""


def _platform():
    if (not sys.platform.startswith('linux') or os.name != 'posix' or
            not all(hasattr(os, x) for x in ('O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC', 'geteuid'))):
        raise StoreError('UNSUPPORTED_STORAGE_PLATFORM')
    if os.geteuid() == 0:
        raise StoreError('PRIVILEGED_STORAGE_DENIED')


def _dirflags():
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _verify_dir(fd):
    s = os.fstat(fd)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o700:
        raise StoreError('PRIVATE_DIRECTORY_REQUIRED')


def _open_root(path):
    if not isinstance(path, (str, Path)):
        raise StoreError('INVALID_OUTPUT_ROOT')
    raw = os.fspath(path)
    if (not raw.startswith('/') or '\x00' in raw or
            any(p in ('', '.', '..') for p in raw[1:].split('/'))):
        raise StoreError('INVALID_OUTPUT_ROOT')
    fd = os.open('/', _dirflags())
    try:
        for part in raw[1:].split('/'):
            next_fd = os.open(part, _dirflags(), dir_fd=fd)
            os.close(fd)
            fd = next_fd
        _verify_dir(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _write(parent, name, data, created):
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=parent)
    created.append((parent, name))
    try:
        os.fchmod(fd, 0o600)
        s = os.fstat(fd)
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or
                stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1):
            raise StoreError('PRIVATE_FILE_REQUIRED')
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise StoreError('STORAGE_WRITE_FAILED')
            view = view[n:]
        os.fsync(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        remaining = memoryview(data)
        while remaining:
            chunk = os.read(fd, min(len(remaining), 65536))
            if not chunk or chunk != remaining[:len(chunk)]:
                raise StoreError('STORAGE_READBACK_MISMATCH')
            remaining = remaining[len(chunk):]
        if os.read(fd, 1):
            raise StoreError('STORAGE_READBACK_MISMATCH')
    finally:
        os.close(fd)


def store_mock_bundles(output_root, plan, receipt, identity, start, fixtures):
    """Write only internally generated mock bundles to an existing private Linux root.

    Local caller must control root/ancestors and use a filesystem supporting Unix
    permissions and directory fsync. Other processes with the same UID and root
    are outside this boundary. A fresh run is valid only after successful return;
    the marker records the write sequence, not crash durability or provenance.
    No network, credentials, arbitrary bytes, live import or automatic export.
    """
    _platform()
    bundles = build_mock_bundles(plan, receipt, identity, start, fixtures)
    fds, files, dirs = [], [], []
    run_name = 'mock-' + uuid.uuid4().hex
    try:
        root = _open_root(output_root)
        fds.append(root)
        def create_dir(parent, name):
            os.mkdir(name, 0o700, dir_fd=parent)
            dirs.append((parent, name))
            fd = os.open(name, _dirflags(), dir_fd=parent)
            fds.append(fd)
            _verify_dir(fd)
            return fd
        run = create_dir(root, run_name)
        for group, name in (('private', 'mock-private.json'), ('audit', 'mock-audit.json')):
            fd = create_dir(run, group)
            for filename in (name, 'manifest.json'):
                _write(fd, filename, bundles[group][filename], files)
            os.fsync(fd)
        _write(run, 'mock-write-complete.json',
               b'{"mode":"MOCK_ONLY","write_sequence":"COMPLETE","security_measurements":"NOT_PERFORMED"}\n', files)
        os.fsync(run)
        os.fsync(root)
        return {'mode': 'MOCK_ONLY', 'run_directory': run_name,
                'private_directory': 'private', 'audit_directory': 'audit',
                'security_measurements': 'NOT_PERFORMED'}
    except BaseException as exc:
        cleanup_failed = False
        for parent, name in reversed(files):
            try:
                os.unlink(name, dir_fd=parent)
            except OSError:
                cleanup_failed = True
        for parent, name in reversed(dirs):
            try:
                os.rmdir(name, dir_fd=parent)
            except OSError:
                cleanup_failed = True
        if cleanup_failed:
            raise StoreError('STORAGE_CLEANUP_INCOMPLETE') from None
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        if isinstance(exc, StoreError):
            raise
        raise StoreError('STORAGE_FAILED') from None
    finally:
        for fd in reversed(fds):
            os.close(fd)
