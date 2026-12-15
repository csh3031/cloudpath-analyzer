import json
from copy import deepcopy
from dataclasses import replace

import pytest

from backend.iac.managed_service_request import evaluate_hcl_service_request, evaluate_plan_service_request
from backend.iac.managed_service_web import analyze_managed_service_upload
from test_aws_s3_authorization_evidence import sample
from test_h3_h4_managed_service_backends import hcl_input as resource_hcl_input
from test_iac_managed_service_request import checked_plan, raw
from test_iac_managed_services import plan, r
from test_plan_adapter import row


def policy(effect='Allow', **overrides):
    stmt = {'Effect': effect, 'Principal': '*', 'Action': 's3:GetObject',
            'Resource': 'arn:aws:s3:::private-secret/*'}
    return json.dumps({'Version': '2012-10-17', 'Statement': [stmt | overrides]})


def fixture(source='hcl', *, endpoint_type='Gateway', bucket_doc=None, endpoint_doc=None):
    request = sample()['request']
    request.update(resource='arn:aws:s3:::private-secret/a', endpoint_type=endpoint_type)
    q = {'kind': 'S3_POLICY_PAIR', 'address': 'aws_vpc_endpoint.a',
         'bucket_policy': 'aws_s3_bucket_policy.a', 'request': request}
    planned = source == 'plan'
    vpc = {'cidr_block': '10.0.0.0/16'}
    bucket = {'bucket': 'private-secret'}
    policy_fields = {'bucket': 'private-secret' if planned else '${aws_s3_bucket.a.bucket}',
                     'policy': policy() if bucket_doc is None else bucket_doc}
    endpoint = {'vpc_id': request['vpc_id'] if planned else '${aws_vpc.a.id}',
                'vpc_endpoint_type': endpoint_type, 'service_name': 'com.amazonaws.ap-northeast-2.s3',
                'policy': policy() if endpoint_doc is None else endpoint_doc}
    if planned:
        vpc['id'] = request['vpc_id']
        endpoint['id'] = request['endpoint_id']
    resources = {'aws_vpc.a': vpc, 'aws_s3_bucket.a': bucket,
                 'aws_s3_bucket_policy.a': policy_fields, 'aws_vpc_endpoint.a': endpoint}
    if planned:
        return checked_plan(plan([row(*a.split('.'), attrs) for a, attrs in resources.items()])), q
    return [r(a, **attrs) for a, attrs in resources.items()], q


def run(resources, q, source='hcl'):
    original = deepcopy((resources, q))
    result = (evaluate_hcl_service_request(resources, raw(q)) if source == 'hcl'
              else evaluate_plan_service_request(raw(resources), raw(q)))
    assert (resources, q) == original
    assert all(value not in repr(result) for value in ('private-secret', q['request']['principal_arn'],
                q['request']['vpc_id'], q['request']['endpoint_id'], 'ap-northeast-2'))
    assert result['authorization_status'] == 'UNKNOWN' and result['connectivity_status'] == 'NOT_EVALUATED'
    assert result['runtime_state'] == 'NOT_OBSERVED' and result['inventory_registration'] == 'NOT_PERFORMED'
    assert result['complete'] is False
    return result


@pytest.mark.parametrize('source,context', [
    ('hcl', 'MATCHED_HCL_DECLARATIONS_ASSERTED_IDS'), ('plan', 'MATCHED_PLAN_CONTEXT')])
@pytest.mark.parametrize('endpoint_type', ['Gateway', 'Interface'])
def test_pair_uses_exact_scoped_context_without_final_authorization(source, context, endpoint_type):
    d, q = fixture(source, endpoint_type=endpoint_type)
    o = run(d, q, source)
    assert o['status'] == 'DOCUMENT_PAIR_EVALUATED'
    assert o['pair_context'] == context and o['document_pair_status'] == 'BOTH_DOCUMENTS_ALLOW_CANDIDATE'
    assert set(o['layers']) == {'bucket', 'endpoint'}
    assert all(ev['matching_allow_count'] == 1 for ev in o['layers'].values())


@pytest.mark.parametrize('layer', ['bucket', 'endpoint'])
def test_explicit_deny_retains_other_document_evidence(layer):
    d, q = fixture(**{layer+'_doc': policy('Deny')})
    o = run(d, q)
    peer = 'bucket' if layer == 'endpoint' else 'endpoint'
    assert o['document_pair_status'] == 'EXPLICIT_DENY'
    assert o['layers'][layer]['matching_deny_count'] == 1
    assert o['layers'][peer]['status'] == 'ALLOW_CANDIDATE'


@pytest.mark.parametrize(('change', 'expected'), [
    ({'Action': 's3:ListBucket'}, 'NO_SHARED_ALLOW_CANDIDATE'),
    ({'Condition': {'IpAddress': {'aws:SourceIp': '10.0.1.0/24'}}}, 'UNKNOWN'),
])
def test_nonmatching_or_unsupported_conditions_do_not_grant(change, expected):
    d, q = fixture(endpoint_doc=policy(**change))
    assert run(d, q)['document_pair_status'] == expected


@pytest.mark.parametrize('fault, layer, reason', [
    ('wrong_bucket_name', 'bucket', 'BUCKET_REQUEST_SCOPE_MISMATCH'),
    ('bucket_ref', 'bucket', 'BUCKET_ATTACHMENT_UNCONFIRMED'),
    ('wrong_type', 'endpoint', 'ENDPOINT_REQUEST_SCOPE_MISMATCH'),
    ('service', 'endpoint', 'ENDPOINT_SERVICE_NOT_REGIONAL_S3'),
    ('vpc_ref', 'endpoint', 'S3_ENDPOINT_DECLARATION_UNCONFIRMED'),
])
def test_declaration_context_guard_continues_independent_supported_layer(fault, layer, reason):
    d, q = fixture(bucket_doc=policy('Deny'), endpoint_doc=policy('Deny'))
    attrs = {x.id: x.attributes for x in d}
    if fault == 'wrong_bucket_name':
        attrs['aws_s3_bucket.a']['bucket'] = 'another-bucket'
    elif fault == 'bucket_ref':
        attrs['aws_s3_bucket_policy.a']['bucket'] = '${var.bucket}'
    elif fault == 'wrong_type':
        q['request']['endpoint_type'] = 'Interface'
    elif fault == 'service':
        attrs['aws_vpc_endpoint.a']['service_name'] = 'com.amazonaws.ap-northeast-2.ec2'
    else:
        attrs['aws_vpc_endpoint.a']['vpc_id'] = '${aws_vpc.missing.id}'
    result = run(d, q)
    assert result['pair_context'] == 'UNCONFIRMED' and result['document_pair_status'] == 'UNKNOWN'
    assert result['layers'][layer]['reason'] == reason
    assert result['layers']['endpoint' if layer == 'bucket' else 'bucket']['status'] == 'EXPLICIT_DENY'


@pytest.mark.parametrize('fault', ['sensitive_id', 'unknown_bucket', 'changed_service', 'wrong_asserted_endpoint', 'wrong_asserted_vpc'])
def test_plan_cross_checks_identity_and_masks(fault):
    d, q = fixture('plan')
    changes = {x['address']: x['change'] for x in d['resource_changes']}
    if fault == 'sensitive_id':
        changes['aws_vpc_endpoint.a']['after_sensitive']['id'] = True
    elif fault == 'unknown_bucket':
        changes['aws_s3_bucket.a']['after_unknown']['bucket'] = True
    elif fault == 'changed_service':
        changes['aws_vpc_endpoint.a']['after']['service_name'] = 'com.amazonaws.us-east-1.s3'
    elif fault == 'wrong_asserted_endpoint':
        q['request']['endpoint_id'] = 'vpce-aaaaaaaa'
    else:
        q['request']['vpc_id'] = 'vpc-aaaaaaaa'
    result = run(d, q, 'plan')
    assert result['pair_context'] == 'UNCONFIRMED' and result['document_pair_status'] == 'UNKNOWN'



def test_duplicate_bucket_policy_attachment_is_unconfirmed():
    d, q = fixture()
    attrs = next(entry.attributes for entry in d if entry.id == q['bucket_policy'])
    d.append(r('aws_s3_bucket_policy.duplicate', **attrs))
    result = run(d, q)
    assert result['pair_context'] == 'UNCONFIRMED'
    assert result['layers']['bucket']['reason'] == 'DUPLICATE_BUCKET_POLICY_ATTACHMENT'


def test_duplicate_planned_endpoint_identity_is_unconfirmed():
    d, q = fixture('plan')
    entries = d['planned_values']['root_module']['resources']
    endpoint = deepcopy(next(entry['values'] for entry in entries if entry['address'] == q['address']))
    d = checked_plan(plan([*entries, row('aws_vpc_endpoint', 'duplicate', endpoint)]))
    result = run(d, q, 'plan')
    assert result['pair_context'] == 'UNCONFIRMED'
    assert result['layers']['endpoint']['reason'] == 'DUPLICATE_PLAN_ENDPOINT_ID'

def test_masked_document_never_enters_matcher_and_other_document_deny_is_visible():
    d, q = fixture('plan', bucket_doc=policy('Deny'))
    next(x['change'] for x in d['resource_changes'] if x['address']==q['address'])['after_sensitive']['policy'] = {'Statement': True}
    result = run(d, q, 'plan')
    assert result['pair_context'] == 'MATCHED_PLAN_CONTEXT'
    assert result['layers']['endpoint']['status'] == 'UNKNOWN'
    assert result['layers']['endpoint']['reason'] == 'POLICY_VALUE_UNRESOLVED'
    assert result['document_pair_status'] == 'EXPLICIT_DENY'


def test_unsupported_account_scope_does_not_promote_any_document():
    d, q = fixture()
    q['request']['bucket_account'] = '099999999999'
    result = run(d, q)
    assert result['document_pair_status'] == 'UNKNOWN' and result['reason'] == 'REQUEST_SCOPE_UNSUPPORTED'


@pytest.mark.parametrize(('key', 'value'), [('address', 'aws_s3_bucket.a'), ('bucket_policy', 'aws_vpc_endpoint.a'),
                                          ('bucket_policy', []), ('kind', {})])
def test_reject_wrong_policy_address_or_request_kind(key, value):
    d, q = fixture()
    q[key] = value
    with pytest.raises(ValueError):
        run(d, q)



def hcl_input(resources):
    entries = []
    for entry in resources:
        attrs = entry.attributes.copy()
        if 'policy' in attrs:
            attrs['policy'] = '${jsonencode('+attrs['policy']+')}'
        entries.append(replace(entry, name=entry.id.split('.')[1], attributes=attrs))
    return resource_hcl_input(entries)
def test_web_adapter_with_actual_hcl_preserves_result_and_source_binding():
    d, q = fixture(endpoint_doc=policy('Deny'))
    body = {'mode': 'HCL_ROOT', 'operation': 'EVALUATE', 'input_identity': 'fixture',
            'files': [hcl_input(d)], 'request_json': json.dumps(q)}
    result = analyze_managed_service_upload(body, 'fixture')
    assert result['evaluation'] == run(d, q)
    assert result['request_identity'].startswith('sha256-managed-service-request-v1:')
    assert result['source_identity'].startswith('sha256-managed-service-source-v1:')
    with pytest.raises(ValueError):
        analyze_managed_service_upload(body, 'stale')
