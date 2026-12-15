"""Direction-specific submitted hairpin CNI evidence on the existing Service path."""

import copy
import json

import pytest

from backend.aws.eks_service_session_evidence import HAIRPIN_CNI_FORMAT
from backend.aws.workload_web import analyze_workload_upload
from test_h3_h4_eks_hairpin_evidence import PORT, SERVICE, SOURCE_PORT, TRANSLATED_PORT, evaluate, hairpin_inputs
from test_h3_h4_workspace import file_entry, identity


EGRESS = 'SOURCE_NETWORK_POLICY_EGRESS'
INGRESS = 'DESTINATION_NETWORK_POLICY_INGRESS'
ENDPOINT_EGRESS = '00000000-0000-0000-0000-000000000251'
ENDPOINT_INGRESS = '00000000-0000-0000-0000-000000000252'
COLLECTED_AT = '2026-11-25T11:00:00+00:00'


def cni_inputs():
    evidence = hairpin_inputs(apply_policy=True)
    _, _, _, policy, translation = evidence
    ingress_selector = policy['networkPolicies'][1]['spec']['podSelector']
    ingress_selector['matchLabels']['role'] = 'frontend'
    hairpin = translation['hairpin']
    endpoints = [dict(policy_uid=item['metadata']['uid'], pod_uid=hairpin['pod_uid'], endpoint_uid=uid)
                 for item, uid in zip(policy['networkPolicies'], (ENDPOINT_EGRESS, ENDPOINT_INGRESS))]
    translation.update(format=HAIRPIN_CNI_FORMAT, cni_hooks=dict(
        complete=True, collected_at=COLLECTED_AT, node_uid=hairpin['node_uid'],
        pod_uid=hairpin['pod_uid'], service_uid=hairpin['service_uid'], primary_veth_attached=True,
        agent_ready=True, policy_enabled=True, policy_endpoints=endpoints,
        events=[
            dict(hook='POD_EGRESS', translation_phase='BEFORE_DNAT_SNAT', timestamp=COLLECTED_AT,
                 verdict='ACCEPT', protocol='TCP', source_ip=hairpin['backend_ip'], source_port=SOURCE_PORT,
                 destination_ip=hairpin['service_ip'], destination_port=PORT,
                 policy_endpoint_uids=[ENDPOINT_EGRESS]),
            dict(hook='POD_INGRESS', translation_phase='AFTER_DNAT_SNAT', timestamp=COLLECTED_AT,
                 verdict='DENY', protocol='TCP', source_ip=hairpin['translated_source_ip'],
                 source_port=TRANSLATED_PORT, destination_ip=hairpin['backend_ip'], destination_port=PORT,
                 policy_endpoint_uids=[ENDPOINT_INGRESS]),
        ],
    ))
    return evidence


def raw_cni_inputs(evidence=None):
    inventory, eks, service, policy, translation = copy.deepcopy(cni_inputs() if evidence is None else evidence)
    eks_raw = json.dumps(eks).encode()
    eks_id = identity('sha256-eks-pod-v1', eks_raw)
    service['eks_input_identity'] = policy['eks_input_identity'] = translation['eks_input_identity'] = eks_id
    service_raw, policy_raw = (json.dumps(item).encode() for item in (service, policy))
    translation['service_input_identity'] = identity('sha256-eks-service-v1', service_raw)
    translation['policy_input_identity'] = identity('sha256-eks-network-policy-v1', policy_raw)
    return dict(inventory=inventory, eks=eks_raw, service=service_raw,
                policy=policy_raw, translation=json.dumps(translation).encode())


def analyze(evidence):
    result, branches = evaluate(evidence)
    return result, branches['app-1'], branches['app-2']


def test_exact_historical_hooks_do_not_change_current_static_checks():
    evidence = cni_inputs()
    before = copy.deepcopy(evidence)
    result, hairpin, sibling = analyze(evidence)
    report = hairpin['cni_hook_evidence']
    assert report['status'] == 'MATCHED_HISTORICAL_EVENT'
    assert report['current_enforcement'] == 'NOT_VERIFIED' and report['live_observation'] is False
    assert [(row['stage'], row['translation_phase'], row['historical_verdict']) for row in report['findings']] == [
        (EGRESS, 'BEFORE_DNAT_SNAT', 'ACCEPT'), (INGRESS, 'AFTER_DNAT_SNAT', 'DENY')]
    assert all(row['matched_events'] == 1 for row in report['findings'])
    legacy = copy.deepcopy(evidence)
    legacy[4]['format'] = 'cloudpath-eks-service-translation-v2'
    legacy[4].pop('cni_hooks')
    old, old_hairpin, old_sibling = analyze(legacy)
    assert sibling == old_sibling and 'cni_hook_evidence' not in sibling
    assert {key: value for key, value in hairpin.items() if key != 'cni_hook_evidence'} == old_hairpin
    assert result['status'] == old['status'] == 'UNKNOWN'
    assert result['session_status'] == 'UNKNOWN' and result['target_selection'] == 'NOT_EVALUATED'
    assert not result['live_observation'] and evidence == before


@pytest.mark.parametrize(('field', 'value', 'reason'), [
    ('node_uid', 'bad', 'SERVICE_CNI_HOOK_SCOPE_MISMATCH'),
    ('pod_uid', 'bad', 'SERVICE_CNI_HOOK_SCOPE_MISMATCH'),
    ('service_uid', 'bad', 'SERVICE_CNI_HOOK_SCOPE_MISMATCH'),
    ('complete', 1, 'SERVICE_CNI_HOOK_INCOMPLETE'),
    ('primary_veth_attached', False, 'SERVICE_CNI_HOOK_ATTACHMENT_UNCONFIRMED'),
    ('agent_ready', None, 'SERVICE_CNI_HOOK_ATTACHMENT_UNCONFIRMED'),
    ('policy_enabled', 1, 'SERVICE_CNI_HOOK_ATTACHMENT_UNCONFIRMED'),
    ('collected_at', '2026-11-25T11:05:01+00:00', 'SERVICE_CNI_HOOK_TIME_GAP'),
    ('collected_at', '2026-11-25T11:00:00', 'SERVICE_CNI_HOOK_INVALID'),
    ('extra', 'not exposed', 'SERVICE_CNI_HOOK_INVALID'),
    ('events', [{}]*65, 'SERVICE_CNI_HOOK_INVALID'),
    ('policy_endpoints', 'wrong', 'SERVICE_CNI_HOOK_INVALID'),
])
def test_bad_nested_evidence_fails_closed_without_removing_sibling(field, value, reason):
    evidence = cni_inputs()
    evidence[4]['cni_hooks'][field] = value
    _, hairpin, sibling = analyze(evidence)
    assert hairpin['cni_hook_evidence']['status'] == 'UNKNOWN'
    assert hairpin['cni_hook_evidence']['reason'] == reason
    assert hairpin['cni_hook_evidence']['findings'] == []
    assert sibling['request_tuple'] is not None


@pytest.mark.parametrize(('field', 'value', 'reason'), [
    ('hook', 'POD_INGRESS', 'SERVICE_CNI_HOOK_NO_MATCH'),
    ('translation_phase', 'AFTER_DNAT_SNAT', 'SERVICE_CNI_HOOK_NO_MATCH'),
    ('source_ip', '10.0.1.10', 'SERVICE_CNI_HOOK_NO_MATCH'),
    ('source_port', TRANSLATED_PORT, 'SERVICE_CNI_HOOK_NO_MATCH'),
    ('destination_ip', '10.0.1.70', 'SERVICE_CNI_HOOK_NO_MATCH'),
    ('destination_port', 444, 'SERVICE_CNI_HOOK_NO_MATCH'),
    ('policy_endpoint_uids', [ENDPOINT_INGRESS], 'SERVICE_CNI_HOOK_NO_MATCH'),
    ('timestamp', '2026-11-25T11:00:01+00:00', 'SERVICE_CNI_HOOK_NO_MATCH'),
    ('timestamp', '2026-11-25T10:54:59+00:00', 'SERVICE_CNI_HOOK_NO_MATCH'),
])
def test_bad_egress_event_keeps_ingress_as_independent_evidence(field, value, reason):
    evidence = cni_inputs()
    evidence[4]['cni_hooks']['events'][0][field] = value
    _, hairpin, _ = analyze(evidence)
    report = hairpin['cni_hook_evidence']
    egress, ingress = report['findings']
    assert report['status'] == 'UNKNOWN'
    assert egress['reason'] == reason and egress['historical_verdict'] is None
    assert ingress['historical_verdict'] == 'DENY'
    assert hairpin['backend_check']['request_status'] == 'UNKNOWN'


@pytest.mark.parametrize('when', ['2026-11-25T10:55:00+00:00', '2026-11-25T20:00:00+09:00'])
def test_event_time_boundary_and_timezone_conversion(when):
    evidence = cni_inputs()
    evidence[4]['cni_hooks']['events'][0]['timestamp'] = when
    _, hairpin, _ = analyze(evidence)
    assert hairpin['cni_hook_evidence']['status'] == 'MATCHED_HISTORICAL_EVENT'


@pytest.mark.parametrize('kind', ['wrong_pod', 'missing'])
def test_policy_endpoint_links_required_per_direction(kind):
    evidence = cni_inputs()
    endpoints = evidence[4]['cni_hooks']['policy_endpoints']
    if kind == 'wrong_pod':
        endpoints[0]['pod_uid'] = evidence[1]['pods'][1]['metadata']['uid']
    else:
        endpoints.pop(0)
    _, hairpin, _ = analyze(evidence)
    egress, ingress = hairpin['cni_hook_evidence']['findings']
    assert egress['reason'] == 'SERVICE_CNI_HOOK_POLICY_ENDPOINT_MISMATCH'
    assert ingress['historical_verdict'] == 'DENY'


def test_conflicting_matching_events_remain_unresolved():
    evidence = cni_inputs()
    events = evidence[4]['cni_hooks']['events']
    events.append(dict(events[0], verdict='DENY'))
    _, hairpin, _ = analyze(evidence)
    egress, ingress = hairpin['cni_hook_evidence']['findings']
    assert egress['reason'] == 'SERVICE_CNI_HOOK_CONFLICT'
    assert egress['historical_verdict'] is None and egress['matched_events'] == 2
    assert ingress['status'] == 'MATCHED_HISTORICAL_EVENT'


def test_unselected_or_unknown_policy_does_not_become_historical_match():
    evidence = cni_inputs()
    evidence[3]['networkPolicies'] = []
    _, hairpin, _ = analyze(evidence)
    assert hairpin['cni_hook_evidence']['status'] == 'NOT_APPLICABLE'
    evidence[3]['profile']['settled'] = False
    _, hairpin, _ = analyze(evidence)
    assert all(row['reason'] == 'SERVICE_CNI_HOOK_POLICY_SELECTION_UNCONFIRMED'
               for row in hairpin['cni_hook_evidence']['findings'])


def test_workload_upload_uses_same_translation_role_and_rejects_policy_drift():
    data = raw_cni_inputs()
    inputs = dict(input_identity='local-input', mode='eks_service_session',
                  files={role: file_entry(role+'.json', raw) for role, raw in data.items()},
                  params=dict(source_namespace='demo', source_pod='app-1', service_namespace='demo',
                              service_name=SERVICE, source_port=SOURCE_PORT, service_port=PORT))
    result = analyze_workload_upload(inputs, 'local-input')['result']
    assert result['translation_input_identity'] == identity('sha256-eks-service-translation-v3', data['translation'])
    assert result['branches'][0]['cni_hook_evidence']['status'] == 'MATCHED_HISTORICAL_EVENT'
    inputs['files']['policy'] = file_entry('policy.json', data['policy'] + b'\n')
    assert analyze_workload_upload(inputs, 'local-input')['result']['reason'] == 'EVIDENCE_IDENTITY_MISMATCH'
