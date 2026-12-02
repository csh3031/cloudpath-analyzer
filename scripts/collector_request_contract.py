"""Synthetic request/response scope review, not AWS wire parameters or dispatch.

All fixture data is supplied locally. No SDK, network, credentials or callbacks.
A consistent fixture is not proof of effective IAM or live request enforcement.
"""
from backend.aws.snapshot import OPERATIONS
from scripts.collector_plan import validate_plan, _shape, _require
from scripts.collector_authorization_contract import review as review_authorization
from scripts.collector_mock_pipeline import simulate_projected, MAX_FIXTURE_PAGES, MAX_FIXTURE_BYTES
from scripts.collector_mock_projection import project_mock_page, _parse, MAX_BYTES
from scripts.collector_mock_admission import verify_mock_audit


def _check_request(p, op, request, token):
    fields = {'mode', 'operation', 'region', 'account', 'filters'}
    if token is not None:
        fields.add('continuation')
    _shape(request, frozenset(fields), 'MOCK_REQUEST_SHAPE')
    _require(all(type(request[k]) is str and request[k] == v for k, v in
                 (('mode','MOCK_ONLY'),('operation',op),('region',p['region']),
                  ('account',p['account']))), 'MOCK_REQUEST_SCOPE')
    f = request['filters']
    _require(type(f) is list and len(f) == 1, 'MOCK_REQUEST_FILTER')
    _shape(f[0], frozenset(('name','values')), 'MOCK_REQUEST_FILTER')
    _require(type(f[0]['name']) is str and f[0]['name'] == OPERATIONS[op][1]
             and type(f[0]['values']) is list and len(f[0]['values']) == 1
             and type(f[0]['values'][0]) is str and f[0]['values'][0] == p['vpc_id'],
             'MOCK_REQUEST_FILTER')
    if token is not None:
        _require(type(request['continuation']) is str and request['continuation'] == token,
                 'MOCK_REQUEST_CONTINUATION')


def review(plan, receipt, identity, start, role, policy, confirmed_digest, caller, fixtures):
    """Review an exact local fixture chain and return only aggregate evidence.

    Every supplied successful page must have a valid VPC scope witness, and each
    continuation must match the preceding projected page of the same operation.
    The existing pipeline independently evaluates schedule, budget and projection.
    A partial chain cannot be called complete. No request or token is returned.
    """
    p = validate_plan(plan)
    review_authorization(p, receipt, identity, start, role, policy, confirmed_digest,
                         caller, cancelled=False, attempts_used=0, operation=p['operations'][0])
    _require(type(fixtures) is dict and len(fixtures) <= len(p['operations']) and
             all(type(k) is str and k in p['operations'] for k in fixtures), 'MOCK_REQUEST_FIXTURES')
    prepared = {}; count = size = 0
    for op in p['operations']:
        pages = fixtures.get(op, [])
        _require(type(pages) is list and len(pages) <= MAX_FIXTURE_PAGES, 'MOCK_REQUEST_FIXTURES')
        count += len(pages)
        _require(count <= MAX_FIXTURE_PAGES, 'MOCK_REQUEST_LIMIT')
        token = None; seen = set(); terminal = False
        prepared[op] = []
        for page in pages:
            _require(not terminal, 'MOCK_REQUEST_SURPLUS')
            _shape(page, frozenset(('request','outcome','elapsed_ms','cancelled','raw')), 'MOCK_REQUEST_PAGE')
            _check_request(p, op, page['request'], token)
            raw = page['raw']; outcome = page['outcome']
            _require(type(outcome) is str and outcome in ('MORE','DONE','DENIED','ERROR'), 'MOCK_REQUEST_OUTCOME')
            if outcome in ('MORE','DONE'):
                _require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, 'MOCK_REQUEST_RAW')
                size += len(raw)
                _require(size <= MAX_FIXTURE_BYTES, 'MOCK_REQUEST_LIMIT')
                audit = project_mock_page(p, op, raw)['mock_audit']
                _require(audit['continuation_present'] == (outcome == 'MORE'), 'MOCK_REQUEST_CONTINUATION')
                if outcome == 'MORE':
                    token = _parse(raw)['NextToken']
                    _require(token not in seen, 'MOCK_REQUEST_REPEATED_CONTINUATION')
                    seen.add(token)
                else:
                    terminal = True
            else:
                _require(raw is None, 'MOCK_REQUEST_RAW')
                terminal = True
            prepared[op].append({k:page[k] for k in ('outcome','elapsed_ms','cancelled','raw')})
    audit = simulate_projected(p,receipt,identity,start,prepared)['mock_audit']
    verify_mock_audit(p,receipt,identity,start,audit)
    complete = audit['stop'] is None and audit['attempts'] == count and all(
        v == 'MOCK_COMPLETE' for v in audit['results'].values())
    return {'schema':'cloudpath-mock-request-review-v1',
            'status':'SYNTHETIC_REQUEST_CHAIN_CONSISTENT' if complete else 'SYNTHETIC_REQUEST_CHAIN_INCOMPLETE',
            'supplied_pages':count,'reviewed_attempts':audit['attempts'],
            'completed_operations':sum(v=='MOCK_COMPLETE' for v in audit['results'].values()),
            'effective_permissions':'NOT_VERIFIED','live_request_enforcement':'NOT_VERIFIED',
            'actual_dispatch':False,'live_admission':'DENIED','product_gate':'OPEN'}
