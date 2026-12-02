"""Private, append-only synthetic approval ledger (Linux local filesystem).

One receipt per key within one trusted root. No dispatch, actual identity, real
clock, live cancellation, cross-root/backup replay protection or same-UID trust.
Durability is conditional on filesystem/fsync behavior. Incomplete records fail
closed; a claimed receipt is never automatically reissued after interruption.
"""
try:
    import fcntl
except ImportError:  # non-Linux unsupported
    fcntl = None
import hashlib
import json
import os
import stat
from contextlib import contextmanager

from scripts.collector_plan import (_epoch, _require, check_mock_candidate,
                                    validate_plan)
from scripts.collector_mock_admission import verify_mock_audit
from scripts.collector_mock_store import _platform, _open_root, StoreError

SCHEMA = 'cloudpath-mock-approval-ledger-v1'
BOUND_SCHEMA = 'cloudpath-mock-approval-ledger-v2-bound'
_TRANSITIONS = {None: {'READY'}, 'READY': {'CLAIMED', 'REVOKED'},
                'CLAIMED': {'FINISHED', 'ABANDONED', 'REVOCATION_REQUESTED'}}
_LIMIT = 4096


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def _digest(obj):
    return hashlib.sha256(_canonical(obj)).hexdigest()


def _valid_digest(s):
    return type(s) is str and len(s) == 64 and all(c in '0123456789abcdef' for c in s)


def _context(plan, receipt, identity):
    p = validate_plan(plan)
    # Validate the receipt at its own approval time; later operations check their
    # own synthetic clock. A malformed/expired claim must never dispatch.
    t = receipt.get('approved_at') if type(receipt) is dict else None
    check_mock_candidate(p, receipt, identity, t, cancelled=False,
                         attempts_used=0, operation=p['operations'][0])
    return p, dict(receipt), dict(identity), _digest(receipt)


@contextmanager
def _locked(root):
    _platform()
    if fcntl is None:
        raise StoreError('UNSUPPORTED_STORAGE_PLATFORM')
    fd = _open_root(root)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        # A successful transaction also synchronizes the directory. A partial
        # record is never removed or repaired automatically.
        yield fd
    except OSError:
        raise StoreError('LEDGER_IO_FAILED') from None
    finally:
        os.close(fd)


def _read(fd, name):
    try:
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    dir_fd=fd)
    except FileNotFoundError:
        return None
    try:
        s = os.fstat(f)
        _require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid()
                 and stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1
                 and 0 < s.st_size <= _LIMIT, 'LEDGER_RECORD_INVALID')
        with os.fdopen(f, 'rb', closefd=False) as stream:
            raw = stream.read(_LIMIT + 1)
        try:
            obj = json.loads(raw)
            _require(type(obj) is dict and _canonical(obj) == raw, 'LEDGER_RECORD_INVALID')
        except (ValueError, UnicodeError, TypeError, RecursionError):
            _require(False, 'LEDGER_RECORD_INVALID')
        return obj
    finally:
        os.close(f)


def _load(fd, key, receipt):
    events = []
    for idx in range(1, 4):
        obj = _read(fd, f'{key}.{idx}.json')
        if obj is None:
            continue
        previous = events[-1] if events else None
        state = obj.get('state'); stamp = obj.get('time'); audit = obj.get('audit_sha256')
        fields = {'schema','key','seq','state','time','previous','audit_sha256'}
        legacy = set(obj) == fields and obj.get('schema') == SCHEMA
        bound = (set(obj) == fields | {'private_bundle_sha256'} and obj.get('schema') == BOUND_SCHEMA
                 and state == 'FINISHED' and _valid_digest(obj.get('private_bundle_sha256')))
        _require((legacy or bound) and obj['key'] == key
                 and type(obj['seq']) is int and obj['seq'] == idx == len(events)+1
                 and type(state) is str and state in _TRANSITIONS.get(previous['state'] if previous else None, set())
                 and _epoch(stamp) and stamp >= (previous['time'] if previous else receipt['approved_at'])
                 and (state not in ('READY','CLAIMED') or stamp < receipt['expires_at'])
                 and obj['previous'] == (_digest(previous) if previous else None)
                 and (_valid_digest(audit) if state == 'FINISHED' else audit is None),
                 'LEDGER_RECORD_INVALID')
        events.append(obj)
    return events


def _append(fd, key, events, state, now, audit=None, *, private_bundle_sha256=None):
    previous = events[-1] if events else None
    _require(state in _TRANSITIONS.get(previous['state'] if previous else None, set()),
             'LEDGER_STATE_DENIED')
    _require(not previous or now >= previous['time'], 'LEDGER_CLOCK_REVERSED')
    obj = dict(schema=SCHEMA,key=key,seq=len(events)+1,state=state,time=now,
               previous=_digest(previous) if previous else None,audit_sha256=audit)
    if private_bundle_sha256 is not None:
        _require(state == 'FINISHED' and _valid_digest(private_bundle_sha256), 'LEDGER_BOUND_DIGEST_INVALID')
        obj.update(schema=BOUND_SCHEMA, private_bundle_sha256=private_bundle_sha256)
    raw = _canonical(obj)
    f = os.open(f"{key}.{obj['seq']}.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
    try:
        os.fchmod(f, 0o600)
        view = memoryview(raw)
        while view:
            n = os.write(f, view)
            if n <= 0:
                raise StoreError('LEDGER_IO_FAILED')
            view = view[n:]
        os.fsync(f)
    finally:
        os.close(f)
    os.fsync(fd)
    return obj


def _result(event, now, receipt):
    state = event['state'] if event else 'UNREGISTERED'
    effective = 'EXPIRED' if state == 'READY' and now >= receipt['expires_at'] else state
    return dict(schema=SCHEMA, state=state, effective_state=effective,
                sequence=event['seq'] if event else 0,
                audit_sha256=event['audit_sha256'] if event else None,
                actual_dispatch=False, live_admission='DENIED', product_gate='OPEN')


def transition(root, plan, receipt, identity, now, action, *, audit=None):
    """Persist a fixed synthetic state transition, not permission to execute.

    REGISTER -> CLAIM -> FINISH/ABANDON/REQUEST_REVOCATION, or REGISTER -> REVOKE. INSPECT is
    read-only. A CLAIM is consumed even if the caller dies before mock work.
    FINISH verifies structural audit consistency and stores only its digest.
    """
    p,r,i,key = _context(plan,receipt,identity)
    _require(_epoch(now) and now >= r['approved_at'], 'LEDGER_INVALID_TIME')
    _require(type(action) is str and action in ('REGISTER','CLAIM','REVOKE','FINISH','ABANDON','INSPECT','REQUEST_REVOCATION'), 'LEDGER_INVALID_ACTION')
    _require(action == 'FINISH' or audit is None, 'LEDGER_UNEXPECTED_AUDIT')
    with _locked(root) as fd:
        events = _load(fd,key,r)
        previous = events[-1] if events else None
        _require(not previous or now >= previous['time'], 'LEDGER_CLOCK_REVERSED')
        if action == 'INSPECT':
            return _result(previous,now,r)
        if action in ('REGISTER','CLAIM'):
            check_mock_candidate(p,r,i,now,cancelled=False,attempts_used=0,operation=p['operations'][0])
        state = {'REGISTER':'READY','CLAIM':'CLAIMED','REVOKE':'REVOKED',
                 'FINISH':'FINISHED','ABANDON':'ABANDONED',
                 'REQUEST_REVOCATION':'REVOCATION_REQUESTED'}[action]
        _require(state in _TRANSITIONS.get(previous['state'] if previous else None,set()), 'LEDGER_STATE_DENIED')
        digest = None
        if action == 'FINISH':
            verify_mock_audit(p,r,i,previous['time'],audit)
            elapsed = audit['events'][-1]['elapsed_ms'] if audit['events'] else 0
            _require(now >= previous['time']+(elapsed+999)//1000, 'LEDGER_AUDIT_TIME_MISMATCH')
            digest = _digest(audit)
        event = _append(fd,key,events,state,now,digest)
        return _result(event,now,r)


def revocation_requested(root, plan, receipt, identity):
    """Read a durable revocation under the same ledger lock. Never proves termination.

    Nonblocking: a busy or invalid ledger fails closed. A missing claim also
    fails closed. Only cooperating same-root callers are within scope.
    """
    _, r, _, key = _context(plan, receipt, identity)
    _platform()
    if fcntl is None:
        raise StoreError('UNSUPPORTED_STORAGE_PLATFORM')
    fd = _open_root(root)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        events = _load(fd, key, r)
        _require(bool(events) and events[-1]['state'] in ('CLAIMED','REVOCATION_REQUESTED'),
                 'LEDGER_ACTIVE_STATE_NOT_VERIFIED')
        return events[-1]['state'] == 'REVOCATION_REQUESTED'
    except OSError:
        raise StoreError('LEDGER_REVOCATION_NOT_VERIFIED') from None
    finally:
        os.close(fd)
