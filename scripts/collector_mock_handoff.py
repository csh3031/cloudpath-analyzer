"""Offline synthetic QA handoff. No inventory import, network, or live admission.

The ledger binds the aggregate audit, not private resource rows. Caller-provided
fixtures can be replayed for comparison, but cannot prove the original rows.
Confirmation is local intent consistency, not an authenticated user identity.
"""
import hashlib
import io
import json
import os
import zipfile
import zlib

from scripts import collector_mock_ledger as ledger
from scripts.collector_mock_bundle import build_mock_bundles, _bundle, _encode
from scripts.collector_mock_admission import verify_mock_audit
from scripts.collector_mock_store import _platform, _open_root, StoreError
from scripts.collector_plan import _require, _epoch, PlanError

MAX_AUDIT_BYTES = 256 * 1024
MAX_ZIP_BYTES = 2 * MAX_AUDIT_BYTES
PURPOSE = 'LOCAL_SYNTHETIC_QA_ONLY'
NAMES = ('mock-audit.json', 'manifest.json')


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _decode(data):
    _require(type(data) is bytes and 0 < len(data) <= MAX_AUDIT_BYTES, 'HANDOFF_SIZE')
    try:
        obj = json.loads(data)
        _require(type(obj) is dict and _encode(obj) == data, 'HANDOFF_ENCODING')
        return obj
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        raise PlanError('HANDOFF_ENCODING') from None


def validate_audit_bundle(bundle, plan, receipt, identity, start):
    """Exact schema/byte validation; rejects private artifacts and extra fields."""
    _require(type(bundle) is dict and set(bundle) == set(NAMES), 'HANDOFF_MEMBERS')
    doc = _decode(bundle[NAMES[0]])
    _decode(bundle[NAMES[1]])
    _require(set(doc) == {'mode','status','actual_dispatch','security_measurements',
                          'observed_inventory','schema','visibility','audit'}
             and doc['mode'] == 'MOCK_ONLY' and doc['actual_dispatch'] is False
             and doc['observed_inventory'] is False and doc['security_measurements'] == 'NOT_PERFORMED'
             and doc['schema'] == 'cloudpath-collector-mock-audit-v1'
             and doc['visibility'] == 'SHAREABLE_SYNTHETIC_ONLY', 'HANDOFF_SCHEMA')
    verify_mock_audit(plan, receipt, identity, start, doc['audit'])
    _require(doc['status'] == 'MOCK_PLAN_COMPLETE' and doc['audit']['stop'] is None
             and all(x == 'MOCK_COMPLETE' for x in doc['audit']['results'].values()), 'HANDOFF_INCOMPLETE')
    _require(_bundle(NAMES[0], doc, visibility='SHAREABLE_SYNTHETIC_ONLY') == bundle, 'HANDOFF_MANIFEST')
    return doc['audit']


def _finished(root, plan, receipt, identity, start, audit):
    """Read under nonblocking shared ledger lock; no creation or mutation."""
    p,r,_,key = ledger._context(plan,receipt,identity)
    _require(_epoch(start), 'HANDOFF_START')
    fd = None
    try:
        _platform()
        _require(ledger.fcntl is not None, 'HANDOFF_LEDGER_UNAVAILABLE')
        fd = _open_root(root)
        ledger.fcntl.flock(fd, ledger.fcntl.LOCK_SH | ledger.fcntl.LOCK_NB)
        events = ledger._load(fd,key,r)
        _require(len(events)==3 and events[1]['state']=='CLAIMED' and events[1]['time']==start
                 and events[2]['state']=='FINISHED' and events[2]['audit_sha256']==ledger._digest(audit),
                 'HANDOFF_LEDGER_NOT_FINISHED')
        return ledger._digest(events[2])
    except (OSError, StoreError):
        raise PlanError('HANDOFF_LEDGER_UNAVAILABLE') from None
    finally:
        if fd is not None:
            os.close(fd)


def _prepare(root, plan, receipt, identity, start, fixtures, purpose):
    _require(type(purpose) is str and purpose == PURPOSE, 'HANDOFF_PURPOSE')
    bundles = build_mock_bundles(plan, receipt, identity, start, fixtures)
    bundle = bundles['audit']
    audit = validate_audit_bundle(bundle, plan, receipt, identity, start)
    terminal = _finished(root, plan, receipt, identity, start, audit)
    # Internal private intent digest; never placed in the shareable ZIP.
    confirmation = ledger._digest(dict(purpose=purpose, receipt=receipt, terminal=terminal,
                         audit=_hash(bundle[NAMES[0]]), manifest=_hash(bundle[NAMES[1]])))
    return bundle, confirmation


def preview(root, plan, receipt, identity, start, fixtures, *, purpose):
    bundle, confirmation = _prepare(root,plan,receipt,identity,start,fixtures,purpose)
    return dict(status='SYNTHETIC_AUDIT_PREVIEW',purpose=PURPOSE,files=2,
                bytes=sum(map(len,bundle.values())),confirmation_private=confirmation,
                authenticated_consent=False,private_inventory_export=False,
                actual_dispatch=False,live_admission='DENIED',product_gate='OPEN')


def confirm(root, plan, receipt, identity, start, fixtures, *, purpose, confirmation):
    """Repeat validation and return only deterministic audit ZIP bytes in memory."""
    bundle, expected = _prepare(root,plan,receipt,identity,start,fixtures,purpose)
    _require(type(confirmation) is str and confirmation==expected,'HANDOFF_CONFIRMATION')
    return _archive(bundle)


def _archive(bundle):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_STORED) as z:
        for n in NAMES:
            info = zipfile.ZipInfo(n)
            info.create_system = 3
            info.external_attr = 0o100600 << 16
            z.writestr(info,bundle[n])
    data = stream.getvalue()
    _require(len(data)<=MAX_ZIP_BYTES,'HANDOFF_SIZE')
    return data


def verify_transfer(data, plan, receipt, identity, start):
    """Recipient-side QA verifier; no extraction, writes, import or private output.

    A structurally valid archive is not authenticated and does not establish
    original execution, ledger state, or sender consent at the recipient.
    """
    _require(type(data) is bytes and 0<len(data)<=MAX_ZIP_BYTES,'HANDOFF_SIZE')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries=z.infolist()
            _require(len(entries)==2 and {x.filename for x in entries}==set(NAMES)
                     and all(not x.is_dir() and x.compress_type==zipfile.ZIP_STORED
                             and 0<x.file_size<=MAX_AUDIT_BYTES and x.compress_size==x.file_size
                             and not x.flag_bits&1 for x in entries), 'HANDOFF_ZIP_MEMBERS')
            bundle={x.filename:z.read(x) for x in entries}
        audit=validate_audit_bundle(bundle,plan,receipt,identity,start)
        _require(_archive(bundle)==data,'HANDOFF_NONCANONICAL_ZIP')
    except PlanError:
        raise
    except (OSError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile, EOFError,zlib.error):
        raise PlanError('HANDOFF_INVALID_ZIP') from None
    return dict(status='SYNTHETIC_AUDIT_CONSISTENT_ONLY',attempts=audit['attempts'],
                completed_operations=len(audit['results']),private_inventory_import=False,
                authenticated_sender=False,ledger_verified_at_receiver=False,
                actual_dispatch=False,live_admission='DENIED',product_gate='OPEN')
