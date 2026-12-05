from copy import deepcopy
import base64
import json

import pytest

from backend.iac.managed_service_segment import evaluate_hcl_service_segment
from backend.iac.managed_service_web import analyze_managed_service_upload
from test_iac_managed_service_segment import attr, data, r
from test_session_analyzer import ref


def fixture():
    resources, original = data(ecs=True)
    weights = {'a': 75, 'b': 25, 'uninspected': 25, 'disabled': 0}
    attr(resources, 'aws_lb_listener.a')['default_action'] = [{
        'type': 'forward',
        'forward': [{'target_group': [
            {'arn': '${aws_lb_target_group.'+name+'.arn}', 'weight': weight}
            for name, weight in weights.items()
        ]}],
    }]
    for group in ('b', 'uninspected', 'disabled'):
        resources.append(r('aws_lb_target_group.'+group, port=5432, protocol='HTTP',
                           target_type='instance', ip_address_type='ipv4', vpc_id=ref('aws_vpc.main')))
        resources.append(r('aws_lb_target_group_attachment.'+group,
                           target_group_arn='${aws_lb_target_group.'+group+'.arn}',
                           target_id=ref('aws_instance.b'), port=5432))
    request = {key: original[key] for key in ('source', 'source_port', 'alb_request', 'assumptions')}
    request.update(kind='ALB_BACKENDS', backends=[
        {key: original[key] for key in ('target_group', 'binding', 'destination')},
        {'target_group': 'aws_lb_target_group.b', 'binding': 'aws_lb_target_group_attachment.b',
         'destination': {'address': 'aws_instance.b', 'subnet': 'aws_subnet.b', 'ip': '10.0.2.20'}},
        {'target_group': 'aws_lb_target_group.b', 'binding': 'aws_lb_target_group_attachment.b',
         'destination': {'address': 'aws_instance.b', 'subnet': 'aws_subnet.b', 'ip': '10.0.2.99'}},
    ])
    return resources, request


def run(resources, request):
    original = deepcopy((resources, request))
    result = evaluate_hcl_service_segment(resources, json.dumps(request).encode())
    assert (resources, request) == original
    assert '10.0.' not in repr(result) and 'test.example' not in repr(result)
    assert result['backend_selection'] == result['target_health'] == result['runtime_state'] == 'NOT_OBSERVED'
    assert result['connectivity_status'] == 'NOT_EVALUATED' and not result['complete']
    return result


def test_weighted_groups_inspect_reachable_blocked_unknown_and_missing_independently():
    result = run(*fixture())
    assert result['status'] == 'BACKENDS_EVALUATED'
    assert result['hypothesis_counts'] == {'REACHABLE': 1, 'BLOCKED': 1, 'UNKNOWN': 1}
    segments = [row['segment'] for row in result['backends']]
    assert [row['destination_port'] for row in segments] == [443, 5432, 5432]
    assert segments[1]['first_blocker_step'] == 'REQ04'
    assert segments[2]['reason'] == 'INSTANCE_ADDRESS_UNCONFIRMED'
    assert [(r['target_group'], r['declared_bindings'], r['inspected_bindings'])
            for r in result['declared_groups']] == [
                ('aws_lb_target_group.a', 1, 1), ('aws_lb_target_group.b', 1, 1),
                ('aws_lb_target_group.uninspected', 1, 0)]


def test_zero_weight_target_is_not_promoted_to_candidate():
    resources, request = fixture()
    request['backends'] = [request['backends'][1] | {
        'target_group': 'aws_lb_target_group.disabled',
        'binding': 'aws_lb_target_group_attachment.disabled',
    }]
    result = run(resources, request)
    assert result['hypothesis_counts'] == {'REACHABLE': 0, 'BLOCKED': 0, 'UNKNOWN': 1}
    assert result['backends'][0]['segment']['reason'] == 'EXPLICIT_TARGET_BINDING_UNRESOLVED'


def test_same_ecs_binding_can_check_distinct_hypothetical_task_placements():
    resources, request = fixture()
    ecs = request['backends'][0]
    second = deepcopy(ecs)
    second['destination']['ip'] = '10.0.2.22'
    request['backends'] = [ecs, second]
    acl = attr(resources, 'aws_network_acl.b')
    acl['egress'].insert(0, dict(acl['egress'][0], rule_no=1, action='deny',
                                cidr_block='10.0.1.11/32'))
    result = run(resources, request)
    assert result['hypothesis_counts'] == {'REACHABLE': 0, 'BLOCKED': 2, 'UNKNOWN': 0}
    assert [x['segment']['first_blocker_step'] for x in result['backends']] == ['RET02', 'RET02']
    assert result['declared_groups'][0]['inspected_bindings'] == 1


@pytest.mark.parametrize('case', ['uncertified_rules', 'missing_listener', 'stickiness'])
def test_selection_uncertainty_propagates_without_any_network_verdict(case):
    resources, request = fixture()
    if case == 'uncertified_rules':
        request['alb_request']['complete_rules'] = False
    elif case == 'missing_listener':
        request['alb_request']['address'] = 'aws_lb_listener.missing'
    else:
        attr(resources,'aws_lb_listener.a')['default_action'][0]['forward'][0]['stickiness'] = [{'enabled': True}]
    result = run(resources, request)
    assert result['status'] == 'UNKNOWN' and result['reason'] == 'ALB_FORWARDING_NOT_ESTABLISHED'
    assert not result['declared_groups']
    assert result['hypothesis_counts']['UNKNOWN'] == len(request['backends'])


@pytest.mark.parametrize('case', ['empty', 'limit', 'duplicate', 'bad_binding', 'extra'])
def test_reject_invalid_batch(case):
    resources, q = fixture()
    if case == 'empty':
        q['backends'] = []
    elif case == 'limit':
        q['backends'] *= 17
    elif case == 'duplicate':
        q['backends'].append(q['backends'][0])
    elif case == 'bad_binding':
        q['backends'][0]['binding'] = 'aws_subnet.a'
    else:
        q['backends'][0]['other'] = True
    with pytest.raises(ValueError):
        run(resources, q)


def hcl_input(resources):
    def literal(value):
        if isinstance(value, str) and value.startswith('${') and value.endswith('}'):
            return value[2:-1]
        if isinstance(value, list):
            return '[' + ', '.join(map(literal, value)) + ']'
        if isinstance(value, dict):
            return '{ ' + ', '.join(f'{key} = {literal(item)}' for key, item in value.items()) + ' }'
        return json.dumps(value)

    def body(attrs):
        return '\n'.join(f'{key} = {literal(value)}' for key, value in attrs.items())

    text = '\n'.join(f'resource "{x.id.split(".")[0]}" "{x.name}" {{\n{body(x.attributes)}\n}}'
                     for x in resources)
    return {'name': 'backends.tf', 'content_base64': base64.b64encode(text.encode()).decode()}


def test_actual_hcl_adapter_produces_same_output_as_normalized_fixture():
    resources, request = fixture()
    result = analyze_managed_service_upload(
        {'input_identity': 'fixture', 'mode': 'HCL_ROOT', 'operation': 'SEGMENT',
         'files': [hcl_input(resources)], 'request_json': json.dumps(request)}, 'fixture')
    assert result['evaluation'] == run(resources, request)
    assert result['request_identity'].startswith('sha256-managed-service-request-v1:')
