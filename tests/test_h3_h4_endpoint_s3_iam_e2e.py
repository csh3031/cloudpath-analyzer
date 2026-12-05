"""Correlate real product adapters over synthetic workload and policy evidence."""

import json
from copy import deepcopy

import pytest

from backend.aws.s3_access_evidence import analyze_s3_access
from backend.aws.s3_web import analyze_s3_upload
from backend.iac.path_workspace import analyze_workspace
from scripts.serve_cloudpath import load_web_app
from test_aws_gateway_endpoint_session_evidence import data as gateway
from test_aws_interface_endpoint_session_evidence import data as interface
from test_aws_s3_unified_evidence import args, change, digest, drop, enc, manifest, rebind_auth
from test_aws_s3_unified_inventory import align, make, refresh
from test_aws_s3_web import body
from test_aws_s3_web_details import rows
from test_h3_h4_workspace import HCL, file_entry, input_body


def evidence_for(mode, endpoint_type, *, action='s3:GetObject', fault=None):
    a = args()
    if endpoint_type == 'Gateway':
        inv, ep, dns, prefix, options = gateway(mode)
        options['prefix_list_raw'] = prefix
        endpoint_id = 'vpce-22222222'
    else:
        inv, ep, dns, options = interface(mode)
        endpoint_id = 'vpce-11111111'
    request = json.loads(a['authorization'])['request']
    resource = request['resource']
    if action == 's3:ListBucket':
        resource = resource.split('/', 1)[0]

    def scope_auth(auth):
        auth['request'].update(action=action, resource=resource, endpoint_id=endpoint_id, endpoint_type=endpoint_type)
        for documents in auth['policies'].values():
            documents[0]['Statement'][0].update(Action=action, Resource=resource)
        deny = auth['policies']['bucket'][0]['Statement'][0]
        deny['Condition']['StringNotEquals']['aws:SourceVpce'] = endpoint_id
        if fault == 'network_policy_and_endpoint_deny':
            auth['policies']['endpoint'][0]['Statement'][0]['Effect'] = 'Deny'

    rebind_auth(a, scope_auth)
    if action == 's3:ListBucket':
        # ListBucket carries a bucket ARN and no object encryption requirement.
        drop(a, 'encryption')
        change(a, 'acl', lambda evidence: evidence['ownership'].update(resource=resource))

    a, identity = make(a)
    ep_doc = json.loads(ep)
    endpoint = ep_doc['VpcEndpoints'][0]
    endpoint['PolicyDocument'] = json.loads(a['authorization'])['policies']['endpoint'][0]
    dns_doc = json.loads(dns)
    if fault in ('accesspoint', 'control', 'unknown_label'):
        label = 'other' if fault == 'unknown_label' else fault
        dns_doc['hostname'] = label+dns_doc['hostname'][len('bucket'):]
    elif fault == 'wrong_dns_region':
        # This is declared by the submitted endpoint and matches the generic
        # network wildcard, while contradicting the S3 regional name.
        endpoint['DnsEntries'][0]['DnsName'] = endpoint['DnsEntries'][0]['DnsName'].replace(
            '.s3.ap-northeast-2.', '.s3.us-east-1.')
        dns_doc['hostname'] = dns_doc['hostname'].replace('.s3.ap-northeast-2.', '.s3.us-east-1.')
    if fault == 'endpoint_document_drift':
        endpoint['PolicyDocument']['Statement'][0]['Effect'] = 'Deny'
    if fault == 'network_policy_and_endpoint_deny':
        policy = json.loads(options['policy_raw'])
        policy['networkPolicies'][-1]['spec']['egress'] = []
        options['policy_raw'] = enc(policy)
    ep = enc(ep_doc)
    dns_doc['endpoint_input_identity'] = 'sha256-vpc-endpoints-v1:'+digest(ep)
    n = dict(inventory_raw=inv, endpoint_raw=ep, observation_raw=enc(dns_doc),
             endpoint_id=endpoint_id, endpoint_type=endpoint_type, source_kind=mode, source_port=50000, **options)
    raw_result = analyze_s3_access(authorization_raw=a['authorization'], binding_raw=None, **n)
    source = raw_result['network']['source_endpoint']
    workload = (source['task_id'] if mode == 'ecs' else
                '/'.join((source['cluster']['name'], source['namespace'], source['pod_name'], source['pod']['uid'])))
    if fault == 'wrong_workload':
        workload = 'a'*32 if mode == 'ecs' else 'demo/demo/other/other'
    identity['selection'].update(service=mode.upper(), workload_ref=workload)
    identity['relationships']['bindings'][0].update(
        service=mode.upper(), workload_ref=workload, kind='TASK_ROLE' if mode == 'ecs' else 'IRSA')
    align(identity)
    refresh(a, identity)
    binding = json.loads(a['network']['binding_raw'])
    binding['network_result_identity'] = raw_result['network_result_identity']
    n['binding_raw'] = enc(binding)
    a['network'] = n
    manifest(a, lambda m: (m['digests'].update(network_binding=digest(n['binding_raw'])),
                           m.update(network_result_identity=binding['network_result_identity'])))
    return a


def run_workspace(evidence):
    app = load_web_app([file_entry(HCL.name, HCL.read_bytes())])
    upload = body(evidence)
    upload['input_identity'] = app.identity
    params = upload['params'].copy()
    mode = 's3_'+params.pop('source_kind')
    request = input_body(app, mode, params, upload['files'])
    original = deepcopy((request, app.snapshot, evidence))
    expected = analyze_s3_upload(upload, app.identity)
    answer = analyze_workspace(app, request)
    assert answer['result'] == expected['result']
    assert answer['view']['authentication_status'] == 'NOT_EVALUATED'
    assert answer['view']['application_status'] == 'NOT_EVALUATED'
    assert answer['view']['authorization_status'] == 'UNKNOWN' and not answer['view']['live_observation']
    assert answer['result']['runtime_identity_status'] == answer['result']['api_status'] == 'UNKNOWN'
    assert analyze_workspace(app, {**request, 'replay_evidence': answer['scenario']['evidence_sha256']}) == answer
    assert (request, app.snapshot, evidence) == original
    return answer, expected


@pytest.mark.parametrize('endpoint_type', ['Gateway', 'Interface'])
@pytest.mark.parametrize('mode', ['ecs', 'eks'])
def test_workload_configuration_joins_endpoint_and_iam_without_runtime_claim(endpoint_type, mode):
    answer, _ = run_workspace(evidence_for(mode, endpoint_type))
    result, view = answer['result'], answer['view']
    assert result['integrated_status'] == 'CONDITIONAL_ACCESS_CANDIDATE'
    assert view['request']['status'] == view['response']['status'] == 'CONDITIONAL_CANDIDATE'
    components = result['components']
    assert components['inventory_source_binding']['status'] == 'ASSERTED_CONFIGURATION_CANDIDATE'
    assert components['request_authorization']['status'] == 'S3_REQUEST_GRANT_CANDIDATE'
    assert components['request_authorization']['grant_path'] == 'IDENTITY'


@pytest.mark.parametrize('endpoint_type', ['Gateway', 'Interface'])
def test_network_first_stop_preserves_correlated_endpoint_denial_as_independent(endpoint_type):
    answer, _ = run_workspace(evidence_for('eks', endpoint_type, fault='network_policy_and_endpoint_deny'))
    result = answer['result']
    assert result['integrated_status'] == 'NETWORK_PATH_BLOCKED_CANDIDATE'
    assert result['first_stop'] == 'SOURCE_NETWORK_POLICY_EGRESS'
    assert answer['view']['response']['status'] == 'NOT_EVALUATED'
    policy = result['components']['request_authorization']
    assert policy['evaluation_mode'] == 'INDEPENDENT_CHECK'
    assert policy['deny_layers'] == ['endpoint']


@pytest.mark.parametrize(('fault', 'binding_reason'), [
    ('endpoint_document_drift', 'S3_ENDPOINT_POLICY_SNAPSHOT_MISMATCH'),
    ('wrong_workload', 'MATCHED_ASSERTED_S3_REQUEST_CONTEXT'),
    ('accesspoint', 'S3_INTERFACE_BUCKET_DNS_NAME_UNCONFIRMED'),
    ('control', 'S3_INTERFACE_BUCKET_DNS_NAME_UNCONFIRMED'),
    ('unknown_label', 'S3_INTERFACE_BUCKET_DNS_NAME_UNCONFIRMED'),
    ('wrong_dns_region', 'S3_INTERFACE_BUCKET_DNS_NAME_UNCONFIRMED'),
])
def test_connected_interface_tcp_is_independent_of_s3_applicability(fault, binding_reason):
    answer, web = run_workspace(evidence_for('ecs', 'Interface', fault=fault))
    result = answer['result']
    assert answer['view']['request']['status'] == answer['view']['response']['status'] == 'CONDITIONAL_CANDIDATE'
    assert result['integrated_status'] == 'UNKNOWN'
    assert result['components']['network']['binding_reason'] == binding_reason
    assert result['components']['request_authorization']['status'] == 'UNKNOWN'
    if fault == 'wrong_workload':
        assert result['components']['inventory_source_binding']['status'] == 'UNKNOWN'
    if binding_reason == 'S3_INTERFACE_BUCKET_DNS_NAME_UNCONFIRMED':
        assert 'Bucket 요청용' in rows(web)['components.network']['reason_ko']


@pytest.mark.parametrize(('fault', 'binding_reason', 'integrated'), [
    (None, 'MATCHED_ASSERTED_S3_REQUEST_CONTEXT', 'CONDITIONAL_ACCESS_CANDIDATE'),
    ('control', 'S3_INTERFACE_BUCKET_DNS_NAME_UNCONFIRMED', 'UNKNOWN'),
])
def test_list_bucket_uses_the_same_interface_bucket_name_guard(fault, binding_reason, integrated):
    answer, _ = run_workspace(evidence_for('ecs', 'Interface', action='s3:ListBucket', fault=fault))
    result = answer['result']
    assert result['integrated_status'] == integrated
    assert result['components']['network']['binding_reason'] == binding_reason
    assert result['components']['authorization']['layers']['identity']['status'] == 'ALLOW_CANDIDATE'


def test_modified_evidence_cannot_be_replayed_as_previous_s3_request():
    payload = evidence_for('ecs', 'Interface')
    app = load_web_app([file_entry(HCL.name, HCL.read_bytes())])
    upload = body(payload)
    params = upload['params'].copy()
    params.pop('source_kind')
    request = input_body(app, 's3_ecs', params, upload['files'])
    result = analyze_workspace(app, request)
    changed = dict(request['files'], observation=file_entry('observation.json', payload['network']['observation_raw']+b' '))
    with pytest.raises(ValueError, match='지문'):
        analyze_workspace(app, {**request, 'files': changed, 'replay_evidence': result['scenario']['evidence_sha256']})
