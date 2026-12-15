"""Same-node Service translation assertions remain bound and counterfactual."""

from copy import deepcopy
import json

import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.eks_service_session_evidence import PROFILE, SAME_NODE_PROFILE
from backend.aws.peering_evidence import _load
from backend.aws.workload_web import analyze_workload_upload
from test_aws_eks_service_session_evidence import inputs, run
from test_aws_local_delivery_evidence import pod_inputs
from test_h3_h4_workspace import file_entry, identity


def same_node_inputs(*, include_self=False):
    evidence = inputs(include_self)
    inventory, pods, _ = pod_inputs(True)
    inventory_raw = json.dumps(inventory).encode()
    evidence[0] = inventory_raw
    _, eks, services, _, translation = evidence
    eks['inventory_identity'] = _load(inventory_raw)[0]
    eks['pods'][1]['spec']['nodeName'] = 'node-1'
    eks['pods'][1]['status'] = pods['pods'][1]['status']
    translation['profile'] = SAME_NODE_PROFILE.copy()
    for endpoint_slice in services['endpointSlices']:
        for endpoint in endpoint_slice['endpoints']:
            if endpoint['targetRef']['name'] == 'app-2':
                endpoint.update(addresses=['10.0.1.71'], nodeName='node-1')
    if include_self:
        services['services'][0]['spec']['ports'][0].update(port=443, name='http')
        for pod, endpoint_slice in zip(eks['pods'], services['endpointSlices']):
            pod['spec']['containers'][0]['ports'][0]['containerPort'] = 443
            endpoint_slice['ports'][0].update(name='http', port=443)
    return evidence


def test_service_translation_uses_existing_node_local_engine():
    evidence = same_node_inputs()
    before = deepcopy(evidence)
    result = run(evidence)
    branch, = result['branches']
    assert result['backend_summary'] == 'ALL_BACKEND_CHECKS_CONDITIONAL'
    assert branch['request_tuple'] == dict(source_ip='10.0.1.70', source_port=50000,
                                           destination_ip='10.0.1.71', destination_port=443)
    assert branch['conditional_reply_tuple'] == dict(
        backend_source_ip='10.0.1.71', backend_source_port=443,
        client_visible_source_ip='172.20.0.11', client_visible_source_port=443,
        destination_ip='10.0.1.70', destination_port=50000)
    assert branch['translation_status'] == 'CONDITIONAL_DNAT_CANDIDATE'
    assert 'SAME_NODE_SOURCE_TUPLE_PRESERVATION_ASSUMED' in branch['assumptions']
    leg = branch['backend_check']
    assert leg['scope'] == 'COUNTERFACTUAL_DIRECT_BACKEND_LEG'
    assert leg['path_kind'] == 'SAME_NODE_POD_DIRECT'
    assert leg['request_status'] == leg['response_status'] == 'CONDITIONAL_CANDIDATE'
    for phase in ('request', 'response'):
        local = {row['stage']: row for row in leg[phase]}
        assert local['LOCAL_ROUTE']['reason'] == 'CONDITIONAL_NODE_LOCAL_DELIVERY'
        for name in ('SOURCE_SG_EGRESS', 'SOURCE_NACL_EGRESS', 'DESTINATION_SG_INGRESS', 'DESTINATION_NACL_INGRESS'):
            assert local[name]['status'] == 'NOT_APPLICABLE'
    assert result['target_selection'] == 'NOT_EVALUATED'
    assert result['session_status'] == 'UNKNOWN' and result['live_observation'] is False
    assert evidence == before


@pytest.mark.parametrize(('index', 'direction', 'first_stop'), [
    (0, 'egress', 'SOURCE_NETWORK_POLICY_EGRESS'),
    (1, 'ingress', 'DESTINATION_NETWORK_POLICY_INGRESS'),
])
def test_existing_network_policy_can_block_the_node_local_leg(index, direction, first_stop):
    evidence = same_node_inputs()
    evidence[3]['networkPolicies'][index]['spec'][direction] = []
    branch, = run(evidence)['branches']
    leg = branch['backend_check']
    assert branch['status'] == 'BACKEND_CONSTRAINT_BLOCK_CANDIDATE'
    assert leg['first_request_stop'] == first_stop
    assert leg['response_status'] == 'NOT_EVALUATED'
    assert all(row['evaluation_mode'] == 'INDEPENDENT_CHECK' for row in leg['response'])
    if direction == 'egress':
        assert leg['request'][-1]['status'] == 'ALLOW_CANDIDATE'
        assert leg['request'][-1]['evaluation_mode'] == 'INDEPENDENT_CHECK'


@pytest.mark.parametrize(('field', 'value'), [
    ('same_node_source_ip_and_port_preserved', False),
    ('same_node_source_ip_and_port_preserved', 1),
    ('same_node_source_ip_and_port_preserved', 'true'),
    ('same_node_veth_path_assumed', False),
    ('same_node_veth_path_assumed', None),
    ('same_node_veth_path_assumed', 'drop-key'),
    ('reverse_conntrack_assumed', False),
    ('policy_backend_tuple_assumed', False),
    ('no_alternate_proxy_or_mesh', False),
    ('proxy_mode', 'ipvs'),
])
def test_translation_profile_requires_both_same_node_assertions_and_all_common_assumptions(field, value):
    evidence = same_node_inputs()
    if value == 'drop-key':
        evidence[4]['profile'].pop(field)
    else:
        evidence[4]['profile'][field] = value
    result = run(evidence)
    branch, = result['branches']
    assert result['status'] == 'UNKNOWN'
    assert branch['reason'] == 'TRANSLATION_PROFILE_UNCONFIRMED'
    assert branch['request_tuple'] is None and branch['backend_check'] is None


def test_legacy_profile_does_not_extend_its_assumptions_to_same_node():
    evidence = same_node_inputs()
    evidence[4]['profile'] = PROFILE.copy()
    branch, = run(evidence)['branches']
    assert branch['reason'] == 'CROSS_NODE_SUBNET_REQUIRED'
    assert branch['request_tuple'] is None


def test_explicit_same_node_profile_preserves_cross_node_behavior():
    evidence = inputs()
    baseline, = run(evidence)['branches']
    evidence[4]['profile'] = SAME_NODE_PROFILE.copy()
    branch, = run(evidence)['branches']
    assert branch == baseline


def test_missing_cni_applicability_leaves_the_backend_unknown():
    evidence = same_node_inputs()
    evidence[3]['profile']['settled'] = False
    branch, = run(evidence)['branches']
    assert branch['reason'] == 'BACKEND_LEG_UNRESOLVED'
    assert branch['backend_check']['first_request_stop'] == 'SOURCE_NETWORK_POLICY_EGRESS'
    assert branch['backend_check']['request'][1]['reason'] == 'NODE_LOCAL_PROFILE_UNCONFIRMED'


def test_hairpin_branch_stays_unknown_when_a_distinct_pod_branch_is_conditional():
    result = run(same_node_inputs(include_self=True), 443, 'demo-web')
    by_pod = {row['pod_name']: row for row in result['branches']}
    assert result['status'] == 'UNKNOWN'
    assert result['backend_summary'] == 'UNRESOLVED_BACKEND_PRESENT'
    assert by_pod['app-1']['reason'] == 'SERVICE_HAIRPIN_TRANSLATION_UNRESOLVED'
    assert by_pod['app-1']['request_tuple'] is None and by_pod['app-1']['backend_check'] is None
    assert by_pod['app-2']['status'] == 'BACKEND_PATH_CANDIDATE'
    view = describe_path('eks_service_session', result)
    branches = {row['label']: row for row in view['branches']}
    assert branches['app-1']['reason'] == 'SERVICE_HAIRPIN_TRANSLATION_UNRESOLVED'
    assert branches['app-1']['path_kind'] is None and branches['app-1']['assumptions'] == []
    assert branches['app-2']['path_kind'] == 'SAME_NODE_POD_DIRECT'
    assert branches['app-2']['assumptions'] == by_pod['app-2']['assumptions']


def bound_inputs(*, include_self=False):
    inventory, eks, service, policy, translation = same_node_inputs(include_self=include_self)
    eks_raw = json.dumps(eks).encode()
    eks_id = identity('sha256-eks-pod-v1', eks_raw)
    service['eks_input_identity'] = policy['eks_input_identity'] = translation['eks_input_identity'] = eks_id
    service_raw, policy_raw = (json.dumps(item).encode() for item in (service, policy))
    translation['service_input_identity'] = identity('sha256-eks-service-v1', service_raw)
    translation['policy_input_identity'] = identity('sha256-eks-network-policy-v1', policy_raw)
    return dict(inventory=inventory, eks=eks_raw, service=service_raw,
                policy=policy_raw, translation=json.dumps(translation).encode())


def test_web_adapter_uses_same_raw_bound_profile():
    inputs = bound_inputs()
    files = {role: file_entry(role+'.json', raw) for role, raw in inputs.items()}
    body = dict(input_identity='local-input', mode='eks_service_session', files=files,
                params=dict(source_namespace='demo', source_pod='app-1', service_namespace='demo',
                            service_name='demo-tls-443', source_port=50000, service_port=443))
    baseline = deepcopy(body)
    answer = analyze_workload_upload(body, 'local-input')
    assert answer['result']['branches'][0]['backend_check']['path_kind'] == 'SAME_NODE_POD_DIRECT'
    assert analyze_workload_upload(body, 'local-input') == answer and body == baseline
    translation = json.loads(inputs['translation'])
    translation['policy_input_identity'] = 'sha256-eks-network-policy-v1:stale'
    body['files']['translation'] = file_entry('translation.json', json.dumps(translation).encode())
    assert analyze_workload_upload(body, 'local-input')['result']['reason'] == 'EVIDENCE_IDENTITY_MISMATCH'
