import json
from copy import deepcopy

import pytest

from backend.aws.s3_unified_evidence import analyze_s3_unified, digest
from test_aws_s3_access_evidence import cfg_change, inv_change
from test_aws_s3_resource_grant_evidence import case, refresh_network, set_limit
from test_aws_s3_unified_cross_account import cross_args, deny
from test_aws_s3_unified_evidence import args, change, drop, g2_fixture, manifest, rebind_auth
from test_aws_s3_unified_inventory import make, refresh
from test_aws_s3_web import check
from test_aws_s3_web_details import rows


def evaluate(evidence):
    original = deepcopy(evidence)
    result = analyze_s3_unified(**evidence)
    component = result['components']['request_authorization']
    assert evidence == original
    assert result['runtime_identity_status'] == result['authorization_status'] == result['api_status'] == 'UNKNOWN'
    assert not result['live_observation']
    assert set(component['layers']) == {'identity', 'boundary', 'session', 'scp', 'rcp', 'bucket', 'endpoint'}
    return result, component


@pytest.mark.parametrize('factory,path', [
    (args, 'IDENTITY'),
    (case, 'RESOURCE_POLICY'),
    (cross_args, 'CROSS_ACCOUNT_IDENTITY_AND_RESOURCE'),
])
def test_existing_supported_allow_paths_are_explained(factory, path):
    result, evidence = evaluate(factory())
    assert result['integrated_status'] == 'CONDITIONAL_ACCESS_CANDIDATE'
    assert evidence['status'] == 'S3_REQUEST_GRANT_CANDIDATE' and evidence['grant_path'] == path
    assert evidence['evaluation_mode'] == 'CONDITIONAL_CHECK' and not evidence['deny_layers']


@pytest.mark.parametrize('layer', ['identity', 'boundary', 'session', 'scp', 'rcp', 'bucket'])
def test_matching_applicable_explicit_deny_identifies_policy_layer(layer):
    if layer == 'identity':
        a = case(identity_effect='Deny')
    elif layer in ('boundary', 'session'):
        a = args()
        set_limit(a, layer, 'deny')
    elif layer in ('scp', 'rcp'):
        a = cross_args()
        change(a, 'organization' if layer == 'scp' else 'resource_organization', lambda x: deny(x, layer))
    else:
        a = args()
        rebind_auth(a, lambda x: x['policies']['bucket'][0]['Statement'][0].pop('Condition'))
    result, evidence = evaluate(a)
    assert result['integrated_status'] == 'UNKNOWN' and result['first_stop'] is None
    assert evidence['status'] == 'S3_REQUEST_EXPLICIT_DENY_CANDIDATE'
    assert evidence['deny_layers'] == [layer]
    entry = evidence['layers'][layer]
    assert entry['status'] == entry['submitted_status'] == 'EXPLICIT_DENY'
    assert entry['evaluation_mode'] == 'CONDITIONAL_CHECK'


def test_bucket_deny_without_ownership_after_earlier_path_stop_stays_independent():
    a = args()
    g2_fixture(a, 'both_blocked')
    drop(a, 'acl')
    result, evidence = evaluate(a)
    assert result['first_stop'] == 'SOURCE_NETWORK_POLICY_EGRESS'
    assert result['integrated_status'] == 'NETWORK_PATH_BLOCKED_CANDIDATE'
    assert evidence['request_path_status'] == 'BLOCKED'
    assert evidence['evaluation_mode'] == 'INDEPENDENT_CHECK'
    # The submitted finding is retained even though ownership cannot be joined.
    entry = evidence['layers']['bucket']
    assert entry['submitted_status'] == 'EXPLICIT_DENY'
    assert entry['status'] == 'UNKNOWN'
    assert entry['reason'] == 'S3_REQUEST_POLICY_BUCKET_SCOPE_UNCONFIRMED'


def test_network_block_without_ownership_change_retains_correlated_policy_evidence():
    a = args()
    rebind_auth(a, lambda x: x['policies']['bucket'][0]['Statement'][0].pop('Condition'))
    inv_change(a['network'], lambda inv: inv['SecurityGroups'][0]['IpPermissionsEgress'].clear())
    refresh_network(a)
    result, evidence = evaluate(a)
    assert result['first_stop'] == 'SOURCE_SG_EGRESS'
    assert result['integrated_status'] == 'NETWORK_PATH_BLOCKED_CANDIDATE'
    assert evidence['request_path_status'] == 'BLOCKED'
    assert evidence['status'] == 'S3_REQUEST_EXPLICIT_DENY_CANDIDATE'
    assert evidence['deny_layers'] == ['bucket'] and evidence['evaluation_mode'] == 'INDEPENDENT_CHECK'



def test_return_path_stop_keeps_conditional_request_policy_result():
    a = args()
    set_limit(a, 'boundary', 'deny')

    def block_return(inv):
        inv['NetworkAcls'][0]['Entries'].append({
            'RuleNumber': 50, 'Protocol': '6', 'RuleAction': 'deny', 'Egress': False,
            'CidrBlock': '198.51.100.0/24', 'PortRange': {'From': 50000, 'To': 50000},
        })

    inv_change(a['network'], block_return)
    refresh_network(a)
    result, evidence = evaluate(a)
    assert result['network_status'] == 'CONDITIONAL_RESPONSE_BLOCKED'
    assert result['first_stop'] == 'DESTINATION_NACL_INGRESS'
    assert evidence['evaluation_mode'] == 'CONDITIONAL_CHECK'
    assert evidence['status'] == 'S3_REQUEST_EXPLICIT_DENY_CANDIDATE'
    assert evidence['deny_layers'] == ['boundary']

def test_endpoint_snapshot_explicit_deny_matches_recomputed_path():
    a = args()
    def block(auth):
        auth['policies']['endpoint'][0]['Statement'][0]['Effect'] = 'Deny'
    rebind_auth(a, block)
    endpoint_policy = json.loads(a['authorization'])['policies']['endpoint'][0]
    cfg_change(a['network'], lambda endpoint: endpoint.update(PolicyDocument=endpoint_policy))
    refresh_network(a)
    result, evidence = evaluate(a)
    assert result['first_stop'] == 'ENDPOINT_POLICY'
    assert evidence['status'] == 'S3_REQUEST_EXPLICIT_DENY_CANDIDATE'
    assert evidence['deny_layers'] == ['endpoint']


def test_endpoint_no_allow_does_not_become_explicit_deny():
    a = args()
    g2_fixture(a, 'endpoint_implicit')
    result, evidence = evaluate(a)
    assert result['first_stop'] == 'ENDPOINT_POLICY'
    assert evidence['status'] == 'S3_REQUEST_ENDPOINT_NO_ALLOW_CANDIDATE' and not evidence['deny_layers']


def test_missing_supported_same_account_grant_remains_scoped_to_supported_paths():
    a = args()
    rebind_auth(a, lambda x: x['policies']['identity'].clear())
    change(a, 'identity', lambda x: x.update(managed_policies=[], managed_arns_before=[], managed_arns_after=[]))
    change(a, 'limits', lambda x: x.update(identity_input_identity='sha256-s3-identity-v1:'+digest(a['identity'])))
    result, evidence = evaluate(a)
    assert result['integrated_status'] == 'UNKNOWN'
    assert evidence['status'] == 'S3_REQUEST_NO_SUPPORTED_GRANT_CANDIDATE'
    set_limit(a, 'boundary', 'unknown')
    assert evaluate(a)[1]['status'] == 'UNKNOWN'


@pytest.mark.parametrize('fault', ['manifest', 'authorization_bytes', 'endpoint_document', 'network_port'])
def test_unbound_evidence_holds_submitted_denial_as_an_independent_result(fault):
    a = case(identity_effect='Deny')
    if fault == 'manifest':
        a['manifest'] = None
    elif fault == 'authorization_bytes':
        a['authorization'] += b' '
    elif fault == 'endpoint_document':
        cfg_change(a['network'], lambda ep: ep.update(PolicyDocument=None))
        refresh_network(a)
    else:
        a['network']['source_port'] += 1
    _, evidence = evaluate(a)
    assert evidence['status'] == 'UNKNOWN' and evidence['evaluation_mode'] == 'INDEPENDENT_CHECK'
    assert not evidence['deny_layers']
    assert evidence['layers']['identity']['submitted_status'] == 'EXPLICIT_DENY'
    assert evidence['layers']['identity']['status'] == 'UNKNOWN'


def test_identity_attachment_and_inventory_source_require_separate_binding():
    a = case(identity_effect='Deny')
    drop(a, 'identity')
    _, evidence = evaluate(a)
    assert evidence['status'] == 'UNKNOWN' and evidence['layers']['identity']['reason'] == 'S3_REQUEST_POLICY_IAM_ATTACHMENT_UNCONFIRMED'
    a, inventory = make(case(identity_effect='Deny'))
    for record in (inventory['selection'], inventory['relationships']['bindings'][0]):
        record['workload_ref'] = 'i-87654321'
    refresh(a, inventory)
    _, evidence = evaluate(a)
    assert evidence['status'] == 'UNKNOWN' and not evidence['deny_layers']
    assert evidence['reason'] == 'S3_REQUEST_POLICY_IAM_SOURCE_UNCONFIRMED'


def test_cross_account_needs_versioned_manifest_for_linked_policy_outcome():
    a = cross_args()
    drop(a, 'resource_organization')
    def change_version(m):
        m['schema'] = 'cloudpath-s3-unified-v1'
        m['digests'].pop('resource_organization')
        m['observed_at'].pop('resource_organization')
    manifest(a, change_version)
    result, evidence = evaluate(a)
    assert result['evidence_status'] == 'ASSERTED_REQUEST_CORRELATED'
    assert evidence['status'] == 'UNKNOWN' and evidence['reason'] == 'S3_REQUEST_POLICY_ACCOUNT_SCOPE_UNCONFIRMED'


def test_web_exposes_korean_evidence_with_original_path_and_reason():
    out = check(case(identity_effect='Deny'))
    items = rows(out)
    summary = items['components.request_authorization']
    assert summary['code'] == 'S3_REQUEST_EXPLICIT_DENY_CANDIDATE'
    assert '가상 요청' in summary['reason_ko'] and summary['evaluation_mode'] == 'CONDITIONAL_CHECK'
    assert any(x['label'] == '거부 근거 정책 계층' and x['value'] == ['identity'] for x in summary['facts'])
    assert items['components.request_authorization.layers.identity']['code'] == 'EXPLICIT_DENY'
    assert items['components.network.network.request[0]']['code'] == 'ALLOW_CANDIDATE'
