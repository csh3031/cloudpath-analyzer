"""Bounded logical deletion of a completed synthetic run on trusted Linux storage.

Not secure erasure, live-data deletion, an authorization boundary against the
same UID, crash recovery, or cleanup of exports/imports/backups.
"""
import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager

from scripts.collector_mock_store import _platform, _open_root, _dirflags, _verify_dir, StoreError
from scripts.collector_mock_bundle import _bundle

_MARKER = b'{"mode":"MOCK_ONLY","write_sequence":"COMPLETE","security_measurements":"NOT_PERFORMED"}\n'
_MAX_BYTES = 8 * 1024 * 1024  # provisional synthetic verification bound
_GROUPS = {'private': ('mock-private.json', 'PRIVATE'),
           'audit': ('mock-audit.json', 'SHAREABLE_SYNTHETIC_ONLY')}


class DeleteError(RuntimeError):
    """Fixed error code only; no private paths, contents or confirmation digest."""


def _stamp(s):
    return (s.st_dev, s.st_ino, s.st_uid, s.st_mode, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _identity(s):
    return (s.st_dev, s.st_ino)


def _names(fd, expected):
    if set(os.listdir(fd)) != set(expected):
        raise DeleteError('UNEXPECTED_RUN_LAYOUT')


def _read_file(fd, name, device):
    s = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or
            stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1 or
            s.st_dev != device or not 0 < s.st_size <= _MAX_BYTES):
        raise DeleteError('UNSAFE_MANAGED_FILE')
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
    try:
        if _stamp(os.fstat(f)) != _stamp(s):
            raise DeleteError('RUN_CHANGED')
        with os.fdopen(f, 'rb', closefd=False) as stream:
            data = stream.read(_MAX_BYTES + 1)
        if len(data) != s.st_size or _stamp(os.fstat(f)) != _stamp(s):
            raise DeleteError('RUN_CHANGED')
        return data, _stamp(s)
    finally:
        os.close(f)


@contextmanager
def _inspect(output_root, run_name):
    fds = []
    try:
        _platform()
        if not isinstance(run_name, str) or re.fullmatch(r'mock-[0-9a-f]{32}', run_name) is None:
            raise DeleteError('INVALID_RUN_ID')
        root = _open_root(output_root)
        fds.append(root)
        device = os.fstat(root).st_dev
        run = os.open(run_name, _dirflags(), dir_fd=root)
        fds.append(run)
        _verify_dir(run)
        if os.fstat(run).st_dev != device:
            raise DeleteError('UNSAFE_MANAGED_DIRECTORY')
        _names(run, ('private', 'audit', 'mock-write-complete.json'))
        marker, marker_stamp = _read_file(run, 'mock-write-complete.json', device)
        if marker != _MARKER:
            raise DeleteError('INVALID_COMPLETION_MARKER')
        files = [(run, 'mock-write-complete.json', marker_stamp, marker)]
        dirs = []
        for group, (filename, visibility) in _GROUPS.items():
            sub = os.open(group, _dirflags(), dir_fd=run)
            fds.append(sub)
            _verify_dir(sub)
            if os.fstat(sub).st_dev != device:
                raise DeleteError('UNSAFE_MANAGED_DIRECTORY')
            _names(sub, (filename, 'manifest.json'))
            data, stamp = _read_file(sub, filename, device)
            manifest, ms = _read_file(sub, 'manifest.json', device)
            try:
                obj = json.loads(data)
                if (not isinstance(obj, dict) or obj.get('schema') != f'cloudpath-collector-mock-{group}-v1' or
                        obj.get('mode') != 'MOCK_ONLY' or obj.get('visibility') != visibility or
                        obj.get('actual_dispatch') is not False or obj.get('observed_inventory') is not False or
                        obj.get('security_measurements') != 'NOT_PERFORMED' or
                        (group == 'private' and obj.get('import_supported') is not False) or
                        _bundle(filename, obj, visibility=visibility) != {filename: data, 'manifest.json': manifest}):
                    raise DeleteError('INVALID_SYNTHETIC_BUNDLE')
            except (ValueError, TypeError, RecursionError, OverflowError):
                raise DeleteError('INVALID_SYNTHETIC_BUNDLE') from None
            files += [(sub, filename, stamp, data), (sub, 'manifest.json', ms, manifest)]
            dirs.append((sub, group))
        # Local, private confirmation; never include in shareable audit or receipt.
        evidence = [run_name, _identity(os.fstat(root)), _identity(os.fstat(run)),
                    [(_identity(os.fstat(fd)), name, stamp, hashlib.sha256(data).hexdigest())
                     for fd, name, stamp, data in files]]
        digest = hashlib.sha256(json.dumps(evidence, separators=(',', ':')).encode('ascii')).hexdigest()
        yield root, run, dirs, files, digest
    except DeleteError:
        raise
    except (OSError, StoreError):
        raise DeleteError('DELETE_PREFLIGHT_REJECTED') from None
    finally:
        for fd in reversed(fds):
            os.close(fd)


def preview_mock_delete(output_root, run_name):
    """Inspect without mutation; confirmation is not authentication or provenance."""
    with _inspect(output_root, run_name) as (_, _, _, files, digest):
        return {'mode': 'MOCK_ONLY', 'scope': 'COMPLETE_MANAGED_RUN',
                'file_count': len(files), 'directory_count': 3,
                'confirmation_private': digest, 'media_sanitization': 'NOT_PERFORMED'}


def delete_mock_run(output_root, run_name, confirmation):
    """Explicit logical deletion only; unexpected entries fail closed.

    The trusted caller must exclude concurrent same-UID writers and open readers.
    No recursive delete, no overwrite, no recovery claim on interrupted deletion.
    """
    with _inspect(output_root, run_name) as (root, run, dirs, files, digest):
        if not isinstance(confirmation, str) or confirmation != digest:
            raise DeleteError('DELETE_CONFIRMATION_MISMATCH')
        # Repeat the identity/layout checks before mutation. Same-UID malicious
        # races and alternate mounts remain outside this synthetic boundary.
        if _identity(os.stat(run_name, dir_fd=root, follow_symlinks=False)) != _identity(os.fstat(run)):
            raise DeleteError('RUN_CHANGED')
        _names(run, ('private', 'audit', 'mock-write-complete.json'))
        for fd, group in dirs:
            if _identity(os.stat(group, dir_fd=run, follow_symlinks=False)) != _identity(os.fstat(fd)):
                raise DeleteError('RUN_CHANGED')
            _names(fd, (_GROUPS[group][0], 'manifest.json'))
        for fd, name, stamp, _ in files:
            if _stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) != stamp:
                raise DeleteError('RUN_CHANGED')
        try:
            # Remove completion marker first; partial failures must never appear
            # as an intact completed run. No auto-retry or unrelated cleanup.
            for fd, name, stamp, _ in files:
                if _stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) != stamp:
                    raise DeleteError('RUN_CHANGED')
                os.unlink(name, dir_fd=fd)
                os.fsync(fd)
            for fd, group in dirs:
                _names(fd, ())
                if _identity(os.stat(group, dir_fd=run, follow_symlinks=False)) != _identity(os.fstat(fd)):
                    raise DeleteError('RUN_CHANGED')
                os.rmdir(group, dir_fd=run)
            _names(run, ())
            os.fsync(run)
            if _identity(os.stat(run_name, dir_fd=root, follow_symlinks=False)) != _identity(os.fstat(run)):
                raise DeleteError('RUN_CHANGED')
            os.rmdir(run_name, dir_fd=root)
            os.fsync(root)
            if run_name in os.listdir(root):
                raise DeleteError('RUN_CHANGED')
        except (OSError, DeleteError):
            raise DeleteError('LOGICAL_DELETE_INCOMPLETE_OR_UNCONFIRMED') from None
        return {'mode': 'MOCK_ONLY', 'status': 'MANAGED_PATHS_REMOVED',
                'files_removed': 5, 'directories_removed': 3,
                'media_sanitization': 'NOT_PERFORMED', 'external_copies': 'NOT_VERIFIED'}
