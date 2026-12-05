"""An asserted Service hairpin tuple is conditional and bound to its evidence."""

from copy import deepcopy
import json

import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.eks_service_session_evidence import HAIRPIN_FORMAT, analyze_eks_service_session
from backend.aws.workload_web import analyze_workload_upload
from test_aws_eks_service_session_evidence import run
from test_h3_h4_eks_same_node_service import same_node_inputs
from test_h3_h4_workspace import file_entry, identity


PORT = 443
SOURCE_PORT = 50000
TRANSLATED_PORT = 51001
SERVICE = 'demo-web'


def hairpin_inputs(*, apply_policy=False):
    evidence = same_node_inputs(include_self=True)
    _, eks, services, policy, translation = evidence
    pod = eks['pods'][0]
    node = eks['nodes'][0]
    service = services['services'][0]
    if not apply_policy:
        policy['networkPolicies'] = []
    translation['format'] = HAIRPIN_FORMAT
    translation['hairpin'] = {
        'service_uid': service['metadata']['uid'],
        'service_ip': service['spec']['clusterIP'],
        'service_port': PORT,
        'pod_uid': pod['metadata']['uid'],
        'node_uid': node['metadata']['uid'],
        'backend_ip': pod['status']['podIP'],
        'backend_port': PORT,
        'source_port': SOURCE_PORT,
        'translated_source_ip': pod['status']['hostIP'],
        'translated_source_port': TRANSLATED_PORT,
        'masquerade_to_node_ip_assumed': True,
    }
    return evidence


def bound_hairpin_inputs(*, apply_policy=False):
    inventory, eks, service, policy, translation = hairpin_inputs(apply_policy=apply_policy)
    eks_raw = json.dumps(eks).encode()
    eks_id = identity('sha256-eks-pod-v1', eks_raw)
    service['eks_input_identity'] = policy['eks_input_identity'] = translation['eks_input_identity'] = eks_id
    service_raw, policy_raw = (json.dumps(item).encode() for item in (service, policy))
    translation['service_input_identity'] = identity('sha256-eks-service-v1', service_raw)
    translation['policy_input_identity'] = identity('sha256-eks-network-policy-v1', policy_raw)
    return dict(inventory=inventory, eks=eks_raw, service=service_raw,
                policy=policy_raw, translation=json.dumps(translation).encode())


def evaluate(evidence):
    report = run(evidence, PORT, SERVICE, source_port=SOURCE_PORT)
    return report, {row['pod_name']: row for row in report['branches']}


def test_hairpin_preserves_original_and_both_translated_directions():
    evidence = hairpin_inputs()
    before = deepcopy(evidence)
    result, branches = evaluate(evidence)
    hairpin = branches['app-1']
    assert result['session_status'] == 'UNKNOWN'
    assert result['target_selection'] == 'NOT_EVALUATED' and result['live_observation'] is False
    assert result['translation_status'] == 'CONDITIONAL_DNAT_AND_HAIRPIN_CANDIDATES'
    assert result['backend_summary'] == 'ALL_BACKEND_CHECKS_CONDITIONAL'
    assert hairpin['translation_status'] == 'CONDITIONAL_HAIRPIN_DNAT_SNAT_CANDIDATE'
    assert hairpin['original_destination'] == {'ip': '172.20.0.10', 'port': PORT}
    assert hairpin['request_tuple'] == dict(source_ip='10.0.1.10', source_port=TRANSLATED_PORT,
                                           destination_ip='10.0.1.70', destination_port=PORT)
    assert hairpin['conditional_reply_tuple'] == dict(
        backend_source_ip='10.0.1.70', backend_source_port=PORT,
        backend_destination_ip='10.0.1.10', backend_destination_port=TRANSLATED_PORT,
        client_visible_source_ip='172.20.0.10', client_visible_source_port=PORT,
        destination_ip='10.0.1.70', destination_port=SOURCE_PORT)
    check = hairpin['backend_check']
    assert check['path_kind'] == 'SAME_POD_SERVICE_HAIRPIN'
    assert check['request_status'] == check['response_status'] == 'CONDITIONAL_CANDIDATE'
    assert [step['status'] for step in check['request'] if '_SG_' in step['stage'] or '_NACL_' in step['stage']] == [
        'NOT_APPLICABLE'] * 4
    assert check['response'] == [dict(stage='SERVICE_HAIRPIN_RETURN_TRANSLATION', status='CONDITIONAL',
                                      reason='SERVICE_HAIRPIN_REVERSE_CONNTRACK_ASSUMED',
                                      evaluation_mode='CONDITIONAL_CHECK')]
    assert branches['app-2']['translation_status'] == 'CONDITIONAL_DNAT_CANDIDATE'
    assert branches['app-2']['request_tuple']['source_ip'] == '10.0.1.70'
    assert evidence == before


@pytest.mark.parametrize('translated_port', [1, SOURCE_PORT, 65535])
def test_explicit_snat_port_is_reversible_at_valid_tcp_port_boundaries(translated_port):
    evidence = hairpin_inputs()
    evidence[4]['hairpin']['translated_source_port'] = translated_port
    _, branches = evaluate(evidence)
    hairpin = branches['app-1']
    assert hairpin['request_tuple']['source_port'] == translated_port
    assert hairpin['conditional_reply_tuple']['backend_destination_port'] == translated_port
    assert hairpin['conditional_reply_tuple']['destination_port'] == SOURCE_PORT


@pytest.mark.parametrize(('key', 'value'), [
    ('service_uid', 'not-bound'),
    ('service_ip', '172.20.0.11'),
    ('service_port', 444),
    ('pod_uid', 'not-bound'),
    ('node_uid', 'not-bound'),
    ('backend_ip', '10.0.1.71'),
    ('backend_port', 444),
    ('source_port', 50001),
    ('translated_source_ip', '10.0.1.70'),
    ('translated_source_ip', '10.0.2.10'),
    ('translated_source_port', 0),
    ('translated_source_port', 65536),
    ('translated_source_port', True),
    ('translated_source_port', '51001'),
    ('masquerade_to_node_ip_assumed', False),
    ('masquerade_to_node_ip_assumed', 1),
    ('unknown_extra_field', True),
])
def test_hairpin_binding_failure_preserves_an_independent_backend(key, value):
    evidence = hairpin_inputs()
    evidence[4]['hairpin'][key] = value
    result, branches = evaluate(evidence)
    assert branches['app-1']['reason'] == 'SERVICE_HAIRPIN_BINDING_MISMATCH'
    assert branches['app-1']['request_tuple'] is None and branches['app-1']['backend_check'] is None
    assert branches['app-2']['status'] == 'BACKEND_PATH_CANDIDATE'
    assert result['status'] == 'UNKNOWN' and result['session_status'] == 'UNKNOWN'


@pytest.mark.parametrize('binding', [None, [], {}])
def test_unavailable_binding_is_unresolved(binding):
    evidence = hairpin_inputs()
    evidence[4]['hairpin'] = binding
    _, branches = evaluate(evidence)
    assert branches['app-1']['reason'] == 'SERVICE_HAIRPIN_BINDING_MISMATCH'


@pytest.mark.parametrize(('fault', 'reason'), [
    ('identity', 'EVIDENCE_IDENTITY_MISMATCH'),
    ('stale', 'SNAPSHOT_TIME_GAP'),
    ('incomplete', 'EVIDENCE_INCOMPLETE'),
    ('source_uid', 'SOURCE_POD_UID_MISMATCH'),
])
def test_shared_evidence_admission_applies_to_hairpin(fault, reason):
    evidence = hairpin_inputs()
    doc = evidence[4]
    if fault == 'identity':
        result = run(evidence, PORT, SERVICE, bind=False)
    else:
        if fault == 'stale':
            doc['collected_at'] = '2026-11-25T11:05:01+00:00'
        elif fault == 'incomplete':
            doc['complete'] = False
        else:
            doc['source_pod_uid'] = 'stale'
        result, _ = evaluate(evidence)
    assert result['reason'] == reason and result['branches'] == []


@pytest.mark.parametrize('fault', ['selected_policy', 'unknown_profile', 'standalone_pod'])
def test_independent_policy_diagnosis_never_uses_guessed_cni_hook_tuples(fault):
    evidence = hairpin_inputs(apply_policy=fault == 'selected_policy')
    if fault == 'unknown_profile':
        evidence[3]['profile']['settled'] = False
    elif fault == 'standalone_pod':
        evidence[1]['pods'][0]['metadata'].pop('ownerReferences')
    result, branches = evaluate(evidence)
    hairpin = branches['app-1']
    assert hairpin['status'] == 'UNKNOWN' and result['status'] == 'UNKNOWN'
    assert hairpin['translation_status'] == 'CONDITIONAL_HAIRPIN_DNAT_SNAT_CANDIDATE'
    assert hairpin['reason'] == 'SERVICE_HAIRPIN_BACKEND_POLICY_UNCONFIRMED'
    check = hairpin['backend_check']
    assert check['first_request_stop'] == 'SOURCE_NETWORK_POLICY_EGRESS'
    assert check['response_status'] == 'NOT_EVALUATED' and check['response'] == []
    assert check['request'][0]['reason'] == ('HAIRPIN_NETWORK_POLICY_TUPLE_UNCONFIRMED'
                                           if fault == 'selected_policy' else 'CNI_POLICY_APPLICABILITY_UNCONFIRMED')
    assert check['request'][0]['evaluation_mode'] == 'CONDITIONAL_CHECK'
    assert all(row['evaluation_mode'] == 'INDEPENDENT_CHECK' for row in check['request'][1:])
    assert check['request'][-1]['status'] == ('ALLOW_CANDIDATE' if fault == 'selected_policy' else 'UNKNOWN')


def test_ingress_isolation_stops_after_independent_egress_diagnosis():
    evidence = hairpin_inputs(apply_policy=True)
    ingress = evidence[3]['networkPolicies'][1]
    ingress['spec']['podSelector']['matchLabels']['role'] = 'frontend'
    evidence[3]['networkPolicies'] = [ingress]
    _, branches = evaluate(evidence)
    checks = branches['app-1']['backend_check']
    assert checks['first_request_stop'] == 'DESTINATION_NETWORK_POLICY_INGRESS'
    assert checks['request'][0]['reason'] == 'NO_POLICY_ISOLATION'
    assert checks['request'][-1]['reason'] == 'HAIRPIN_NETWORK_POLICY_TUPLE_UNCONFIRMED'
    assert checks['response_status'] == 'NOT_EVALUATED'


@pytest.mark.parametrize('port_case', ['number', 'name'])
def test_existing_service_port_limits_apply_to_hairpin(port_case):
    evidence = hairpin_inputs()
    update = evidence[2]['services'][0]['spec']['ports'][0]
    check = evidence[2]['endpointSlices'][0]['ports'][0]
    if port_case == 'number':
        evidence[1]['pods'][0]['spec']['containers'][0]['ports'][0]['containerPort'] = 8080
        evidence[4]['hairpin']['backend_port'] = check['port'] = 8080
        reason = 'VPC_CNI_SERVICE_CONTAINER_PORT_MISMATCH'
    else:
        update['name'] = 'different'
        for sl in evidence[2]['endpointSlices']:
            sl['ports'][0]['name'] = 'different'
        reason = 'VPC_CNI_NAMED_PORT_MISMATCH'
    _, branches = evaluate(evidence)
    hairpin = branches['app-1']
    assert hairpin['reason'] == reason and hairpin['backend_check'] is None
    assert hairpin['translation_status'] == 'CONDITIONAL_HAIRPIN_DNAT_SNAT_CANDIDATE'


def test_invalid_v2_envelope_is_rejected():
    evidence = hairpin_inputs()
    del evidence[4]['hairpin']
    with pytest.raises(ValueError, match='translation assumptions wrapper'):
        evaluate(evidence)


def test_one_ready_hairpin_branch_does_not_claim_actual_target_selection():
    evidence = hairpin_inputs()
    evidence[2]['endpointSlices'][1]['endpoints'][0]['conditions']['ready'] = False
    result, branches = evaluate(evidence)
    assert list(branches) == ['app-1']
    assert result['translation_status'] == 'CONDITIONAL_HAIRPIN_DNAT_SNAT_CANDIDATE'
    assert result['target_selection'] == 'NOT_EVALUATED'


def test_web_adapter_and_view_keep_both_directions_and_the_v2_fingerprint():
    inputs = bound_hairpin_inputs()
    params = dict(source_namespace='demo', source_pod='app-1', service_namespace='demo',
                  service_name=SERVICE, source_port=SOURCE_PORT, service_port=PORT)
    body = dict(input_identity='local-input', mode='eks_service_session',
                files={role: file_entry(role+'.json', raw) for role, raw in inputs.items()}, params=params)
    result = analyze_workload_upload(body, 'local-input')['result']
    assert result == analyze_eks_service_session(*inputs.values(), *params.values())
    assert result['translation_input_identity'] == identity('sha256-eks-service-translation-v2', inputs['translation'])
    branch = describe_path('eks_service_session', result)['branches'][0]
    assert branch['path_kind'] == 'SAME_POD_SERVICE_HAIRPIN'
    assert branch['conditional_reply_tuple']['backend_destination_port'] == TRANSLATED_PORT
    assert branch['reason'] == 'SERVICE_HAIRPIN_BACKEND_CONDITIONAL'
