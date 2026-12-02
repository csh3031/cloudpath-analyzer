"""Offline, synthetic transport intent review. No resolver, SDK, socket or credentials.

The finite region catalogue is reviewed against the EC2 service endpoints table.
A matching intent is not evidence of DNS, TLS, effective egress or live dispatch.
"""
import hashlib
import json
from scripts.collector_plan import validate_plan, plan_digest, _shape, _require
from scripts.collector_authorization_contract import contract_digest as auth_digest
from scripts.collector_request_contract import review as review_requests
from scripts.collector_mock_pipeline import MAX_FIXTURE_PAGES

# AWS commercial partition, standard regional endpoints only, reviewed 2026-12-02.
REGIONS = frozenset('''us-east-1 us-east-2 us-west-1 us-west-2 af-south-1
ap-east-1 ap-east-2 ap-south-1 ap-south-2 ap-southeast-1 ap-southeast-2
ap-southeast-3 ap-southeast-4 ap-southeast-5 ap-southeast-6 ap-southeast-7
ap-northeast-1 ap-northeast-2 ap-northeast-3 ca-central-1 ca-west-1
 eu-central-1 eu-central-2 eu-west-1 eu-west-2 eu-west-3 eu-south-1
 eu-south-2 eu-north-1 il-central-1 mx-central-1 me-south-1 me-central-1 sa-east-1'''.split())


def expected_transport(plan):
    p = validate_plan(plan)
    _require(p['region'] in REGIONS, 'MOCK_TRANSPORT_REGION_UNREVIEWED')
    return dict(mode='MOCK_ONLY', endpoint='https://ec2.'+p['region']+'.amazonaws.com',
                port=443, signing_region=p['region'], signing_service='ec2',
                verify_tls=True, proxy=False, redirects=False, endpoint_override=False,
                ambient_config=False)


def contract_digest(plan, role, policy):
    p = validate_plan(plan)
    value=dict(schema='cloudpath-mock-transport-contract-v1', plan_sha256=plan_digest(p),
               authorization_sha256=auth_digest(p,role,policy), transport=expected_transport(p))
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def _check_intent(intent, expected):
    _shape(intent, frozenset(expected), 'MOCK_TRANSPORT_SHAPE')
    _require(all(type(intent[k]) is type(v) and intent[k] == v for k,v in expected.items()),
             'MOCK_TRANSPORT_SCOPE')


def review(plan, receipt, identity, start, role, policy, confirmed_digest, caller,
           fixtures, transport_confirmed_digest, intents):
    """Require exactly one matching synthetic transport intent per supplied page.

    Intents are untrusted fixture claims, never runtime settings. No URL parsing,
    normalization, resolution, connection, request serialization or auth occurs.
    """
    p = validate_plan(plan)
    expected = expected_transport(p)
    _require(type(transport_confirmed_digest) is str and
             transport_confirmed_digest == contract_digest(p,role,policy),
             'MOCK_TRANSPORT_NOT_CONFIRMED')
    _require(type(fixtures) is dict and len(fixtures)<=len(p['operations']) and
             all(type(k) is str and k in p['operations'] for k in fixtures), 'MOCK_TRANSPORT_FIXTURES')
    _shape(intents, frozenset(fixtures), 'MOCK_TRANSPORT_INTENTS')
    count=0
    for op,pages in fixtures.items():
        entries=intents[op]
        _require(type(pages) is list and type(entries) is list and
                 len(entries)==len(pages)<=MAX_FIXTURE_PAGES, 'MOCK_TRANSPORT_INTENTS')
        count+=len(entries)
        _require(count<=MAX_FIXTURE_PAGES, 'MOCK_TRANSPORT_LIMIT')
        for intent in entries:
            _check_intent(intent, expected)
    request=review_requests(p,receipt,identity,start,role,policy,confirmed_digest,caller,fixtures)
    complete=request['status']=='SYNTHETIC_REQUEST_CHAIN_CONSISTENT'
    return dict(schema='cloudpath-mock-transport-review-v1',
                status='SYNTHETIC_TRANSPORT_CHAIN_CONSISTENT' if complete else 'SYNTHETIC_TRANSPORT_CHAIN_INCOMPLETE',
                reviewed_intents=count, reviewed_attempts=request['reviewed_attempts'],
                completed_operations=request['completed_operations'],
                dns='NOT_VERIFIED', tls='NOT_VERIFIED', effective_egress='NOT_VERIFIED',
                effective_permissions='NOT_VERIFIED', actual_dispatch=False,
                live_admission='DENIED', product_gate='OPEN')
