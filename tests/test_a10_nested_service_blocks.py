"""Real HCL for repeated service targets and nested iterator scopes."""
import json
from copy import deepcopy

import pytest

from backend.iac.managed_service_request import evaluate_plan_service_request
from backend.iac.managed_service_web import analyze_managed_service_upload
from backend.iac.managed_services import project_hcl_services
from backend.iac.upload_snapshot import load_project_snapshot
from test_a10_dynamic_provider import service_dynamic
from test_a10_module_service_segments import body
from test_iac_managed_service_request import checked_plan
from test_iac_managed_services import plan
from test_plan_adapter import row


TARGETS = '''{
  primary = { arn = module.targets.arn, port = 443, weight = 90 }
  canary = { arn = module.canary.arn, port = 8443, weight = 10 }
}'''
BOUND_TARGETS = '''
dynamic "load_balancer" {
  for_each = var.placement.targets
  iterator = binding
  content {
    target_group_arn = binding.value.arn
    container_name = binding.key
    container_port = binding.value.port
  }
}
'''
WEIGHTED = '''
forward {
  dynamic "target_group" {
    for_each = GROUPS
    iterator = target
    content {
      arn = target.value.arn
      weight = target.value.weight
    }
  }
}
'''


def fixture(*, action='nested', containers=('primary', 'canary')):
    files, single = service_dynamic()
    main = files['main.tf']
    main += '''
module "canary" {
  source = "./targets"
  network = module.net.placement
  port = 8443
  target_type = "ip"
}
'''
    files['main.tf'] = main.replace('target_arn = module.targets.arn', 'groups = ' + TARGETS).replace(
        'target = module.targets.arn', 'targets = ' + TARGETS)
    edge = files['edge/main.tf'].split('  dynamic "default_action"')[0].replace(
        'variable "target_arn" { type = string }', 'variable "groups" { type = any }')
    if action == 'nested':
        edge += '''
dynamic "default_action" {
  for_each = [var.groups]
  iterator = target
  content {
    type = "forward"
''' + WEIGHTED.replace('GROUPS', 'target.value') + '\n  }\n}\n'
    else:
        edge += 'default_action {\n  type = "forward"\n' + WEIGHTED.replace('GROUPS', 'var.groups') + '\n}\n'
    files['edge/main.tf'] = edge + '}\n'
    app = files['app/main.tf'].split('dynamic "load_balancer"')[0]
    definitions = [{'name': name, 'portMappings': [{'containerPort': port, 'hostPort': port, 'protocol': 'tcp'}]}
                   for name, port in zip(containers, (443, 8443))]
    files['app/main.tf'] = '\n'.join(
        '  container_definitions = ' + json.dumps(json.dumps(definitions))
        if line.strip().startswith('container_definitions = ') else line for line in app.splitlines()
    ) + '\n' + BOUND_TARGETS + '}\n'
    first = {k: single.pop(k) for k in ('target_group', 'binding', 'destination')}
    second = deepcopy(first)
    second['target_group'] = 'module.canary.aws_lb_target_group.web'
    return files, dict(single, kind='ALB_BACKENDS', backends=[first, second])


def project(files, request):
    payload = body(files, request)
    original = deepcopy(payload)
    result = analyze_managed_service_upload(payload, 'current-workspace')
    assert payload == original
    resources, identity, snapshot = load_project_snapshot(payload['files'][0], root='.', tfvars='check.tfvars')
    assert identity.startswith('sha256-hcl-project-v1:')
    rows = snapshot['iac_common_model']['managed_services']['resources']
    return result, resources, rows


@pytest.mark.parametrize('action', ['nested', 'static-parent'])
def test_weighted_groups_keep_each_container_mapping_and_request_port(action):
    files, request = fixture(action=action)
    result, _, rows = project(files, request)
    assert 'project_context_issues' not in result, result
    listener = next(row for row in rows if row['address'] == request['alb_request']['address'])
    expected = {row['target_group']: weight for row, weight in zip(request['backends'], (90, 10))}
    assert {t['address']: t['configured_weight'] for t in listener['forwarding_candidate']['targets']} == expected
    evaluation = result['evaluation']
    paths = [row['segment'] for row in evaluation['backends']]
    assert evaluation['status'] == 'BACKENDS_EVALUATED', evaluation
    assert [x['destination_port'] for x in paths] == [443, 8443]
    assert paths[0]['segment_prediction'] == 'REACHABLE'
    assert paths[1]['segment_prediction'] == 'BLOCKED'
    assert evaluation['target_health'] == evaluation['backend_selection'] == 'NOT_OBSERVED'
    assert 'fixture.example' not in repr(result) and '10.0.2.21' not in repr(result)


def test_unmatched_container_mapping_does_not_use_a_siblings_port():
    files, request = fixture(containers=('primary', 'other'))
    result, _, _ = project(files, request)
    first, other = [row['segment'] for row in result['evaluation']['backends']]
    assert first['destination_port'] == 443 and first['segment_prediction'] == 'REACHABLE'
    assert other['reason'] == 'EXPLICIT_TARGET_BINDING_UNRESOLVED'
    assert other['destination_port'] is None and other['segment_prediction'] == 'UNKNOWN'


def test_static_binding_can_accompany_dynamic_binding_without_losing_either():
    files, request = fixture()
    app = files['app/main.tf']
    files['app/main.tf'] = app.replace(BOUND_TARGETS, '''
load_balancer {
  target_group_arn = var.placement.targets.primary.arn
  container_name = "primary"
  container_port = 443
}
''' + BOUND_TARGETS.replace('for_each = var.placement.targets', 'for_each = { canary = var.placement.targets.canary }'))
    result, _, _ = project(files, request)
    assert [row['segment']['destination_port'] for row in result['evaluation']['backends']] == [443, 8443]


@pytest.mark.parametrize('fault', ['unknown-weight', 'empty-required-groups', 'too-many-groups', 'unmodeled-nested'])
def test_incomplete_nested_template_has_no_partial_forwarding(fault):
    files, request = fixture(action='static-parent')
    edge = files['edge/main.tf']
    if fault == 'unknown-weight':
        edge = edge.replace('weight = target.value.weight', 'weight = target.value.missing')
    elif fault == 'empty-required-groups':
        edge = edge.replace('for_each = var.groups', 'for_each = []')
    elif fault == 'too-many-groups':
        edge = edge.replace('for_each = var.groups', 'for_each = [var.groups.primary, var.groups.primary, '
                            'var.groups.primary, var.groups.primary, var.groups.primary, var.groups.primary]')
    else:
        edge = edge.replace('dynamic "target_group"', 'dynamic "unmodeled"')
    files['edge/main.tf'] = edge
    result, resources, _ = project(files, request)
    listener = next(r for r in resources if r.id == request['alb_request']['address'])
    assert 'dynamic' in listener.attributes['default_action'][0]['forward'][0]
    assert result['project_context_issues'] == ['DYNAMIC_BLOCK_UNRESOLVED']
    assert result['evaluation']['hypothesis_counts'] == {'REACHABLE': 0, 'BLOCKED': 0, 'UNKNOWN': 2}


def test_empty_optional_ecs_attachments_do_not_invent_bindings():
    files, request = fixture()
    files['app/main.tf'] = files['app/main.tf'].replace('for_each = var.placement.targets', 'for_each = {}')
    result, resources, _ = project(files, request)
    assert 'project_context_issues' not in result
    service = next(r for r in resources if r.id == request['backends'][0]['binding'])
    assert 'load_balancer' not in service.attributes
    assert result['evaluation']['hypothesis_counts'] == {'REACHABLE': 0, 'BLOCKED': 0, 'UNKNOWN': 2}


def weighted_plan(fault):
    modules = {
        'module.edge': [
            row('aws_lb', 'entry', {'arn': 'lb-fixture', 'load_balancer_type': 'application'}, 'module.edge.'),
            row('aws_lb_listener', 'entry', {
                'load_balancer_arn': 'lb-fixture', 'protocol': 'HTTPS', 'port': 443, 'default_action': [{
                    'type': 'forward', 'forward': [{'target_group': [
                        {'arn': 'target-primary-fixture', 'weight': 90},
                        {'arn': 'target-canary-fixture', 'weight': 20 if fault == 'different-weight' else 10},
                    ]}],
                }],
            }, 'module.edge.'),
        ],
    }
    for name, port in (('targets', 443), ('canary', 8443)):
        group = 'primary' if name == 'targets' else name
        scope = f'module.{name}'
        modules[scope] = [row('aws_lb_target_group', 'web', {
            'arn': f'target-{group}-fixture', 'port': port, 'protocol': 'HTTP',
            'target_type': 'ip', 'ip_address_type': 'ipv4',
        }, scope + '.')]
    app = 'module.app["blue"]'
    blocks = [{'target_group_arn': f'target-{name}-fixture', 'container_name': name, 'container_port': port}
              for name, port in (('primary', 443), ('canary', 8443))]
    if fault == 'wrong-port':
        blocks[1]['container_port'] = 443
    definitions = [{'name': name, 'portMappings': [{'containerPort': port, 'hostPort': port, 'protocol': 'tcp'}]}
                   for name, port in (('primary', 443), ('canary', 8443))]
    service = row('aws_ecs_service', 'web', {
        'task_definition': 'task-fixture', 'launch_type': 'FARGATE', 'load_balancer': blocks,
    }, app + '.')
    modules[app] = [service, row('aws_ecs_task_definition', 'web', {
        'arn': 'task-fixture', 'network_mode': 'awsvpc', 'container_definitions': json.dumps(definitions),
    }, app + '.')]
    doc = checked_plan(plan([r for resources in modules.values() for r in resources]))
    doc['planned_values']['root_module'] = {'child_modules': [
        {'address': name, 'resources': resources} for name, resources in modules.items()
    ]}
    if fault == 'sensitive-bindings':
        change = next(c['change'] for c in doc['resource_changes'] if c['address'] == service['address'])
        change['after_sensitive'] = {'load_balancer': True}
    return doc


@pytest.mark.parametrize('fault', [None, 'wrong-port', 'different-weight', 'sensitive-bindings'])
def test_nested_hcl_and_supplied_plan_keep_target_relationships_and_uncertainty(fault):
    files, request = fixture()
    _, resources, _ = project(files, request)
    rule = request['alb_request']
    hcl = project_hcl_services(resources, request=rule, flattened_module_references=True)['request_evaluation']
    supplied = weighted_plan(fault)
    planned = evaluate_plan_service_request(json.dumps(supplied).encode(), json.dumps(rule).encode())
    assert hcl['status'] == planned['status'] == 'FORWARD_CONFIGURATION_CANDIDATE'
    assert hcl['selected_rule'] == planned['selected_rule'] == rule['address']
    for result in (hcl, planned):
        assert result['runtime_state'] == 'NOT_OBSERVED' and result['connectivity_status'] == 'NOT_EVALUATED'
        assert 'fixture.example' not in repr(result) and 'target-primary-fixture' not in repr(result)
    groups = lambda result: {t['address']: t['configured_weight'] for t in result['targets']}
    primary, canary = (b['target_group'] for b in request['backends'])
    assert groups(hcl) == {primary: 90, canary: 10}
    assert groups(planned) == {primary: 90, canary: 20 if fault == 'different-weight' else 10}
    ports = lambda result: {b['target_group']: [x['port'] for x in b['bindings']] for b in result['path_bindings']}
    assert ports(hcl) == {primary: [443], canary: [8443]}
    expected = {primary: [443], canary: [8443]}
    if fault == 'wrong-port':
        expected[canary] = []
    elif fault == 'sensitive-bindings':
        expected = {primary: [], canary: []}
    assert ports(planned) == expected
