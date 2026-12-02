"""Bound local synthetic private handoff, not real inventory or sender authentication.

One complete synthetic result binds exact private ZIP bytes to the same terminal
record as the aggregate audit. The recipient uses the same trusted local ledger.
No secrets, network, filesystem extraction, import or live authorization.
"""
import hashlib
import io
import zipfile
import zlib

from scripts import collector_mock_ledger as ledger
from scripts.collector_mock_bundle import build_mock_bundles, _bundle
from scripts.collector_mock_handoff import validate_audit_bundle, _decode
from scripts.collector_mock_pipeline import _identities
from scripts.collector_mock_projection import project_mock_page, MAX_ROWS
from scripts.collector_mock_bundle import _encode
from scripts.collector_mock_store import _open_root, _platform, StoreError
from scripts.collector_plan import PlanError, _require, _epoch, validate_plan
from backend.aws.snapshot import OPERATIONS
import os

PURPOSE = 'LOCAL_PRIVATE_SYNTHETIC_REVIEW_ONLY'
NAMES = ('mock-private.json', 'manifest.json')
MAX_ARCHIVE = 512 * 1024


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _archive(bundle):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_STORED) as z:
        for name in NAMES:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o100600 << 16
            z.writestr(info, bundle[name])
    result = stream.getvalue()
    _require(len(result) <= MAX_ARCHIVE, 'BOUND_ARCHIVE_SIZE')
    return result


def _validate_private(bundle, plan, audit):
    p = validate_plan(plan)
    _require(type(bundle) is dict and set(bundle) == set(NAMES), 'BOUND_MEMBERS')
    d = _decode(bundle[NAMES[0]])
    _decode(bundle[NAMES[1]])
    _require(set(d) == {'mode','status','actual_dispatch','security_measurements','observed_inventory',
                        'schema','visibility','region','vpc_id','operations','projection','import_supported'}
             and d['schema'] == 'cloudpath-collector-mock-private-v1'
             and d['mode'] == 'MOCK_ONLY' and d['visibility'] == 'PRIVATE'
             and d['status'] == 'MOCK_PLAN_COMPLETE' and d['actual_dispatch'] is False
             and d['observed_inventory'] is False and d['import_supported'] is False
             and d['security_measurements'] == 'NOT_PERFORMED'
             and d['region'] == p['region'] and d['vpc_id'] == p['vpc_id']
             and d['operations'] == audit['results'], 'BOUND_PRIVATE_SCHEMA')
    groups = {OPERATIONS[op][0] for op in p['operations']}
    _require(type(d['projection']) is dict and set(d['projection']) == groups, 'BOUND_GROUPS')
    for op in p['operations']:
        group = OPERATIONS[op][0]
        rows = d['projection'][group]
        expected_rows = [e['rows'] for e in audit['events'] if e['operation'] == op]
        _require(type(rows) is list and len(rows) == sum(expected_rows), 'BOUND_ROW_COUNT')
        # Reapply the existing projection to the exact page-sized slices. Reject
        # unexpected fields instead of silently redacting them at the receiver.
        pos = 0
        for n in expected_rows:
            _require(n <= MAX_ROWS, 'BOUND_ROW_COUNT')
            chunk = rows[pos:pos+n]
            again = project_mock_page(p,op,_encode({group:chunk}))['private_projection'][group]
            _require(again == chunk, 'BOUND_PROJECTION')
            pos += n
        ids = _identities(group,rows)
        _require(len(ids) == len(set(ids)), 'BOUND_DUPLICATE_ID')
    _require(_bundle(NAMES[0],d,visibility='PRIVATE') == bundle, 'BOUND_MANIFEST')
    return d


def _prepare(plan, receipt, identity, start, fixtures):
    bundles = build_mock_bundles(plan,receipt,identity,start,fixtures)
    audit = validate_audit_bundle(bundles['audit'],plan,receipt,identity,start)
    _validate_private(bundles['private'],plan,audit)
    return audit, _archive(bundles['private'])


def execute_bound(root, plan, receipt, identity, start, fixtures):
    """Claim once; commit both digests together; never return private data."""
    p,r,i,key = ledger._context(plan,receipt,identity)
    ledger.transition(root,p,r,i,start,'CLAIM')
    try:
        audit,data = _prepare(p,r,i,start,fixtures)
        finish = start + (audit['events'][-1]['elapsed_ms']+999)//1000
        _require(_epoch(finish), 'BOUND_FINISH_TIME')
    except BaseException:
        try:
            ledger.transition(root,p,r,i,start,'ABANDON')
        except Exception:
            raise PlanError('BOUND_TERMINAL_UNCERTAIN') from None
        raise
    try:
        with ledger._locked(root) as fd:
            events = ledger._load(fd,key,r)
            _require(len(events)==2 and events[-1]['state']=='CLAIMED' and events[-1]['time']==start,
                     'BOUND_CLAIM_NOT_ACTIVE')
            event = ledger._append(fd,key,events,'FINISHED',finish,ledger._digest(audit),
                                   private_bundle_sha256=_hash(data))
            _require(event['private_bundle_sha256']==_hash(data),'BOUND_TERMINAL_UNCERTAIN')
    except Exception:
        # No retry after ambiguous write or concurrent revocation.
        raise PlanError('BOUND_TERMINAL_UNCERTAIN') from None
    return dict(status='BOUND_SYNTHETIC_COMPLETE',ledger_state='FINISHED',
                private_data_returned=False,actual_dispatch=False,live_admission='DENIED',product_gate='OPEN')


def _terminal(root, plan, receipt, identity, start, audit, data):
    _,r,_,key = ledger._context(plan,receipt,identity)
    _platform()
    fd = None
    try:
        fd = _open_root(root)
        ledger.fcntl.flock(fd,ledger.fcntl.LOCK_SH|ledger.fcntl.LOCK_NB)
        ev = ledger._load(fd,key,r)
        _require(len(ev)==3 and ev[1]['state']=='CLAIMED' and ev[1]['time']==start
                 and ev[2]['state']=='FINISHED' and ev[2]['schema']==ledger.BOUND_SCHEMA
                 and ev[2]['audit_sha256']==ledger._digest(audit)
                 and ev[2]['private_bundle_sha256']==_hash(data),'BOUND_EVIDENCE_MISMATCH')
        return ledger._digest(ev[2])
    except (OSError,StoreError):
        raise PlanError('BOUND_LEDGER_UNAVAILABLE') from None
    finally:
        if fd is not None:os.close(fd)


def _intent(root,plan,receipt,identity,start,fixtures,purpose):
    _require(type(purpose) is str and purpose==PURPOSE,'BOUND_PURPOSE')
    audit,data=_prepare(plan,receipt,identity,start,fixtures)
    terminal=_terminal(root,plan,receipt,identity,start,audit,data)
    return data,ledger._digest({'terminal':terminal,'purpose':purpose,'archive':_hash(data)})


def preview(root,plan,receipt,identity,start,fixtures,*,purpose):
    data,digest=_intent(root,plan,receipt,identity,start,fixtures,purpose)
    return dict(status='PRIVATE_SYNTHETIC_PREVIEW',bytes=len(data),confirmation_private=digest,
                visibility='PRIVATE',authenticated_consent=False,actual_dispatch=False,live_admission='DENIED')


def confirm(root,plan,receipt,identity,start,fixtures,*,purpose,confirmation):
    data,expected=_intent(root,plan,receipt,identity,start,fixtures,purpose)
    _require(type(confirmation) is str and confirmation==expected,'BOUND_CONFIRMATION')
    return data


def verify_local(data,root,plan,receipt,identity,start,audit_bundle):
    """Strict canonical receipt check against local bound record; no extraction."""
    _require(type(data) is bytes and 0<len(data)<=MAX_ARCHIVE,'BOUND_ARCHIVE_SIZE')
    audit=validate_audit_bundle(audit_bundle,plan,receipt,identity,start)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries=z.infolist()
            _require(len(entries)==2 and {e.filename for e in entries}==set(NAMES)
                     and all(not e.is_dir() and e.compress_type==zipfile.ZIP_STORED
                             and 0<e.file_size<=256*1024 and e.compress_size==e.file_size
                             and not e.flag_bits&1 for e in entries),'BOUND_ZIP_MEMBERS')
            bundle={e.filename:z.read(e) for e in entries}
        _validate_private(bundle,plan,audit)
        _require(_archive(bundle)==data,'BOUND_ZIP_NONCANONICAL')
    except PlanError:raise
    except (OSError,ValueError,RuntimeError,NotImplementedError,zipfile.BadZipFile,EOFError,zlib.error):
        raise PlanError('BOUND_ZIP_INVALID') from None
    _terminal(root,plan,receipt,identity,start,audit,data)
    return dict(status='PRIVATE_SYNTHETIC_BOUND_CONSISTENT',visibility='PRIVATE',
                inventory_imported=False,authenticated_sender=False,observed_inventory=False,
                actual_dispatch=False,live_admission='DENIED',product_gate='OPEN')
