"""Offline EC2 adapter boundary. No SDK import, credentials, transport or dispatch.
Pre-execution intent is independent of future caller/lease/response observations.
The result review is not proof of authority consumption or authenticated provenance.
"""
import hashlib
import json
from backend.aws.snapshot import OPERATIONS
from scripts import collector_plan as plan, collector_authorization_contract as auth
from scripts import collector_transport_contract as transport, collector_offline_job as job
from scripts import collector_approval_authority as authority

SCOPE_FIELDS = frozenset(('plan','receipt','role','policy','confirmed_digest','transport_confirmed_digest'))


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def scope_from_job(fixture):
    plan._shape(fixture, job.FIELDS, 'ADAPTER_JOB_SHAPE')
    return {k: fixture[k] for k in SCOPE_FIELDS}


def review_scope(scope):
    """Validate the prospective synthetic scope without requiring a future response."""
    plan._shape(scope, SCOPE_FIELDS, 'ADAPTER_SCOPE_SHAPE')
    p = plan.validate_plan(scope['plan'])
    r = scope['receipt']
    plan._shape(r, plan.RECEIPT_FIELDS, 'ADAPTER_RECEIPT_SHAPE')
    expected = plan.record_mock_approval(p, plan.plan_digest(p), r['approved_at'])
    plan._require(all(type(r[k]) is type(expected[k]) and r[k] == expected[k] for k in expected),
                  'ADAPTER_RECEIPT_CHANGED')
    a = auth.contract_digest(p, scope['role'], scope['policy'])
    t = transport.contract_digest(p, scope['role'], scope['policy'])
    plan._require(type(scope['confirmed_digest']) is str and scope['confirmed_digest'] == a,
                  'ADAPTER_AUTH_CHANGED')
    plan._require(type(scope['transport_confirmed_digest']) is str and scope['transport_confirmed_digest'] == t,
                  'ADAPTER_TRANSPORT_CHANGED')
    # Exact scope includes explicit ordered operations and budget through plan digest.
    # Canonical policy ordering is deliberately handled by the existing auth contract.
    return dict(schema='cloudpath-offline-adapter-scope-v1',
                status='OFFLINE_SCOPE_REVIEWED_NOT_APPROVED',
                scope_sha256=_digest(dict(domain='OFFLINE_PRE_EXECUTION_SCOPE_V1',
                                          plan_sha256=plan.plan_digest(p), receipt=expected,
                                          authorization_sha256=a, transport_sha256=t)),
                operations=len(p['operations']), max_attempts=p['max_attempts'],
                actual_dispatch=False, live_admission='DENIED', release_approval='PENDING')


def approval_request(action, scope, confirmed_scope):
    """Build an offline broker request only; never authenticate or grant execution."""
    result = review_scope(scope)
    plan._require(type(confirmed_scope) is str and confirmed_scope == result['scope_sha256'],
                  'ADAPTER_SCOPE_CHANGED')
    plan._require(type(action) is str and action in authority.ACTIONS, 'ADAPTER_ACTION')
    return authority.request_bytes(action, confirmed_scope)


def first_page_descriptor(scope, confirmed_scope, operation):
    """Private SDK-shaped first-page descriptor for testing only; no dispatch path.
    No arbitrary kwargs, caller-selected method, endpoint override or NextToken.
    Pagination is reviewed against prior projected responses in the existing chain.
    """
    result = review_scope(scope)
    plan._require(type(confirmed_scope) is str and confirmed_scope == result['scope_sha256'],
                  'ADAPTER_SCOPE_CHANGED')
    p = plan.validate_plan(scope['plan'])
    plan._require(type(operation) is str and operation in p['operations'], 'ADAPTER_OPERATION')
    return dict(schema='cloudpath-offline-ec2-descriptor-v1', mode='MOCK_ONLY',
                method=operation.replace('-', '_'), parameters={('Filter' if operation == 'describe-nat-gateways' else 'Filters'): [
                    {'Name': OPERATIONS[operation][1], 'Values': [p['vpc_id']]}]},
                scope_sha256=confirmed_scope, actual_dispatch=False, live_admission='DENIED')


def review_result(scope, confirmed_scope, fixture):
    """Review a completed synthetic chain against the prospective scope.
    Separate result digest does not mutate/reissue the prospective approval.
    No private response bytes, credentials, or request tokens are returned.
    """
    expected = review_scope(scope)['scope_sha256']
    plan._require(type(confirmed_scope) is str and confirmed_scope == expected, 'ADAPTER_SCOPE_CHANGED')
    observed = review_scope(scope_from_job(fixture))['scope_sha256']
    plan._require(observed == expected, 'ADAPTER_RESULT_SCOPE_CHANGED')
    checked = job.review(fixture)
    return dict(schema='cloudpath-offline-adapter-result-v1',
                status='OFFLINE_RESULT_REVIEWED_NOT_AUTHENTICATED', scope_sha256=expected,
                result_sha256=_digest(dict(domain='OFFLINE_POST_EXECUTION_RESULT_V1',
                                           scope_sha256=expected, job_sha256=checked['job_sha256'])),
                completed_operations=checked['completed_operations'],
                reviewed_attempts=checked['reviewed_attempts'],
                authority_consumption='NOT_VERIFIED', runtime_enforcement='NOT_VERIFIED',
                actual_dispatch=False, live_admission='DENIED', release_approval='PENDING')
