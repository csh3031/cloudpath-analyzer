"""Synthetic lease metadata only: no credentials, IO, clock, SDK or dispatch.
An unauthenticated fixture must never grant access, prove deletion, or prove IAM.
"""
import hashlib
import json
from scripts.collector_plan import (validate_plan, check_mock_candidate, _shape,
                                    _require, _epoch, _match)
from scripts.collector_transport_contract import contract_digest as transport_digest, review as review_transport
from scripts.collector_mock_pipeline import MAX_FIXTURE_PAGES
from scripts.collector_mock_run import MAX_PAGE_MS

LEASE_FIELDS = frozenset(('mode', 'lease_id', 'issued_at', 'expires_at', 'source', 'refresh', 'persist'))
USE_FIELDS = frozenset(('mode', 'lease_id', 'start_ms', 'end_ms'))


def _lease(p, receipt, lease):
    _shape(lease, LEASE_FIELDS, 'MOCK_LEASE_SHAPE')
    _require(type(lease['mode']) is str and lease['mode'] == 'MOCK_ONLY'
             and _match(lease['lease_id'], r'synthetic-[a-z0-9]{1,32}')
             and type(lease['source']) is str and lease['source'] == 'SYNTHETIC_METADATA_ONLY'
             and lease['refresh'] is False and lease['persist'] is False, 'MOCK_LEASE_MODE')
    issued, expires = lease['issued_at'], lease['expires_at']
    _require(_epoch(issued) and _epoch(expires) and _epoch(receipt['approved_at'])
             and receipt['approved_at'] <= issued < expires <= p['expires_at'], 'MOCK_LEASE_WINDOW')
    return dict(lease)


def contract_digest(plan, receipt, role, policy, caller, lease):
    p = validate_plan(plan)
    _shape(receipt, frozenset(('schema','mode','plan_sha256','approved_at','expires_at')), 'MOCK_LEASE_RECEIPT')
    # Reuse consent and role checks without acquiring identity or a real session.
    from scripts.collector_authorization_contract import review as review_auth, contract_digest as auth_digest
    identity = {k:p[k] for k in ('mode','account','partition','region')}
    review_auth(p,receipt,identity,receipt['approved_at'],role,policy,auth_digest(p,role,policy),caller,
                cancelled=False,attempts_used=0,operation=p['operations'][0])
    value = dict(schema='cloudpath-mock-session-contract-v1',transport_sha256=transport_digest(p,role,policy),
                 receipt=receipt,caller=caller,lease=_lease(p,receipt,lease))
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,
                                     allow_nan=False).encode('ascii')).hexdigest()


def review(plan, receipt, identity, start, role, policy, confirmed_digest, caller,
           fixtures, transport_confirmed_digest, intents, lease, session_confirmed_digest, uses):
    """Bind one synthetic lease to one consent and every supplied fixture page.

    A complete chain must finish strictly before expiry. No auto-refresh or reuse
    of another lease within this review. Durable replay and real time are not proven.
    """
    p = validate_plan(plan)
    check_mock_candidate(p,receipt,identity,start,cancelled=False,attempts_used=0,operation=p['operations'][0])
    l = _lease(p,receipt,lease)
    _require(l['issued_at'] <= start < l['expires_at'], 'MOCK_LEASE_NOT_ACTIVE')
    _require(type(session_confirmed_digest) is str and session_confirmed_digest ==
             contract_digest(p,receipt,role,policy,caller,l), 'MOCK_LEASE_NOT_CONFIRMED')
    # Validate all pre-existing request/transport contracts before reviewing usage.
    transport = review_transport(p,receipt,identity,start,role,policy,confirmed_digest,caller,
                                 fixtures,transport_confirmed_digest,intents)
    _shape(uses,frozenset(fixtures),'MOCK_LEASE_USES')
    elapsed=0; count=0
    for op in p['operations']:
        if op not in fixtures:
            continue
        pages, entries = fixtures[op], uses[op]
        _require(type(entries) is list and len(entries)==len(pages), 'MOCK_LEASE_USES')
        for page, entry in zip(pages,entries):
            _shape(entry,USE_FIELDS,'MOCK_LEASE_USE_SHAPE')
            _require(type(entry['mode']) is str and entry['mode']=='MOCK_ONLY'
                     and type(entry['lease_id']) is str and entry['lease_id']==l['lease_id'], 'MOCK_LEASE_CHANGED')
            ms=page['elapsed_ms']; begin=start*1000+elapsed; end=begin+ms
            _require(type(ms) is int and 0<=ms<=MAX_PAGE_MS+1 and
                     type(entry['start_ms']) is int and type(entry['end_ms']) is int and
                     entry['start_ms']==begin and entry['end_ms']==end, 'MOCK_LEASE_USE_TIME')
            _require(l['issued_at']*1000 <= begin <= end < l['expires_at']*1000, 'MOCK_LEASE_EXPIRED')
            elapsed+=ms; count+=1
            _require(count<=MAX_FIXTURE_PAGES,'MOCK_LEASE_LIMIT')
    complete=transport['status']=='SYNTHETIC_TRANSPORT_CHAIN_CONSISTENT'
    return dict(schema='cloudpath-mock-session-review-v1',
                status='SYNTHETIC_SESSION_CHAIN_CONSISTENT' if complete else 'SYNTHETIC_SESSION_CHAIN_INCOMPLETE',
                reviewed_uses=count,reviewed_attempts=transport['reviewed_attempts'],
                completed_operations=transport['completed_operations'],
                credential_material='NOT_USED',credential_erasure='NOT_VERIFIED',
                session_revocation='NOT_VERIFIED',trusted_clock='NOT_VERIFIED',
                durable_replay='NOT_VERIFIED',effective_permissions='NOT_VERIFIED',
                actual_dispatch=False,live_admission='DENIED',product_gate='OPEN')
