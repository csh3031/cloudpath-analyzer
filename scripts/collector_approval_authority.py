"""Offline approval authority prototype. No AWS, dispatch, or installed service.
Trusted launcher must provide a protected directory, fixed role UIDs and a
connected AF_UNIX socket; no caller-controlled role IDs or state paths.
"""
import hashlib
import json
import os
import re
import socket
import sqlite3
import stat
import struct
from pathlib import Path

MAX_REQUEST = 1024
ROLES = ('operator', 'worker', 'analyzer')
ACTIONS = {'ISSUE': ('operator', None, 'READY'),
           'REVOKE': ('operator', 'READY', 'REVOKED'),
           'CONSUME': ('worker', 'READY', 'CONSUMED')}


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def plan_digest(job):
    if type(job) is not str or not re.fullmatch(r'(?:[0-9a-f]{32}|[0-9a-f]{64})', job):
        raise ValueError('invalid synthetic job')
    # Legacy 128-bit synthetic IDs retain their exact digest and state semantics.
    purpose = ('OFFLINE_SYNTHETIC_APPROVAL_ONLY' if len(job) == 32
               else 'OFFLINE_BOUND_COLLECTION_JOB_V1')
    return hashlib.sha256(canonical({'job': job, 'purpose': purpose, 'dispatch': False})).hexdigest()


def policy(roles):
    if type(roles) is not dict or set(roles) != set(ROLES):
        raise ValueError('role configuration')
    ids = list(roles.values())
    if any(type(i) is not int or i <= 0 or i >= 2**32-1 for i in ids) or len(set(ids)) != 3 or os.geteuid() in ids or os.geteuid() == 0:
        raise ValueError('roles and nonroot authority must be distinct')
    return canonical(roles).decode('ascii')


def state_path(root):
    root = Path(root)
    s = root.lstat()
    if not root.is_absolute() or root.resolve() != root or not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o700:
        raise ValueError('unsafe state directory')
    return root / 'authority.sqlite3'


def connect(path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1:
        raise ValueError('unsafe state file')
    db = sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, timeout=1, isolation_level=None)
    try:
        db.execute('PRAGMA synchronous=FULL')
        if db.execute('PRAGMA journal_mode').fetchone() != ('delete',):
            raise ValueError('unexpected journal mode')
        return db
    except BaseException:
        db.close()
        raise


def initialize(root, roles):
    """Explicit initial provisioning only; never called on request or restart."""
    config = policy(roles)
    path = state_path(root)
    if any(path.parent.iterdir()):
        raise ValueError('initialization requires an empty protected directory')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    db = connect(path)
    try:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE configuration (id INTEGER PRIMARY KEY CHECK(id=1), roles TEXT NOT NULL)')
        db.execute('INSERT INTO configuration VALUES (1, ?)', (config,))
        db.execute("CREATE TABLE records (job TEXT PRIMARY KEY NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('READY','CONSUMED','REVOKED')))")
        db.execute('COMMIT')
    finally:
        db.close()
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def request_bytes(action, job):
    return canonical({'action': action, 'job': job, 'digest': plan_digest(job)})


def transition(root, roles, uid, raw):
    """Internal domain transition. Only handle_connection supplies production peer UID."""
    try:
        config = policy(roles)
        if type(uid) is not int or type(raw) is not bytes or len(raw) > MAX_REQUEST:
            return 'DENIED'
        req = json.loads(raw)
        if type(req) is not dict or set(req) != {'action', 'job', 'digest'} or raw != canonical(req):
            return 'DENIED'
        action, job, digest = (req[k] for k in ('action', 'job', 'digest'))
        if type(action) is not str or action not in ACTIONS or digest != plan_digest(job):
            return 'DENIED'
        role, before, after = ACTIONS[action]
        if uid != roles[role]:
            return 'DENIED'
        db = connect(state_path(root))
        try:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT id,roles FROM configuration').fetchall() != [(1, config)]:
                return 'DENIED'
            row = db.execute('SELECT digest,state FROM records WHERE job=?', (job,)).fetchone()
            if before is None:
                if row is not None:
                    return 'DENIED'
                db.execute('INSERT INTO records VALUES (?,?,?)', (job, digest, after))
            else:
                if row != (digest, before):
                    return 'DENIED'
                db.execute('UPDATE records SET state=? WHERE job=?', (after, job))
            db.execute('COMMIT')
            return after
        finally:
            db.close()
    except (OSError, ValueError, TypeError, OverflowError, RecursionError, sqlite3.Error):
        return 'DENIED'


def handle_connection(conn, root, roles):
    """One bounded request; actual Linux peer UID, not an asserted request field."""
    result = 'DENIED'
    try:
        if conn.family != socket.AF_UNIX or conn.type & socket.SOCK_STREAM != socket.SOCK_STREAM:
            return result
        conn.settimeout(1)
        _, uid, _ = struct.unpack('=iII', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('=iII')))
        # One frame followed by EOF; no dispatch or persistent connection.
        raw = bytearray()
        import time
        deadline = time.monotonic() + 1
        while len(raw) <= MAX_REQUEST:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return result
            conn.settimeout(remaining)
            part = conn.recv(MAX_REQUEST + 1 - len(raw))
            if not part:
                result = transition(root, roles, uid, bytes(raw))
                break
            raw.extend(part)
            if len(raw) > MAX_REQUEST:
                break
        conn.settimeout(1)
        conn.sendall(canonical({'status': result, 'live_admission': 'DENIED'}))
    except (OSError, ValueError, struct.error):
        pass
    finally:
        conn.close()
    return result
