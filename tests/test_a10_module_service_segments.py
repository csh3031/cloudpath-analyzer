"""Drive the existing SG/NACL session evaluator through real module ZIP input."""

import json
from copy import deepcopy

import pytest

from backend.iac.managed_service_segment import evaluate_hcl_service_segment
from backend.iac.managed_service_web import analyze_managed_service_upload
from backend.iac.upload_snapshot import load_project_snapshot, package_project_folder
from test_session_analyzer import fixture as network_fixture


def hcl_value(value):
    if isinstance(value, str) and value.startswith('${') and value.endswith('}'):
        return value[2:-1]
    if isinstance(value, list):
        return '[' + ', '.join(hcl_value(item) for item in value) + ']'
    return json.dumps(value)


def network_hcl(blocked):
    resources = network_fixture()
    if blocked == 'request':
        resources[-1].attributes['ingress'] = []
    if blocked == 'response':
        resources[-1].attributes['egress'] = []
    lines = []
    for resource in resources:
        kind, name = resource.id.split('.')
        lines.append(f'resource "{kind}" "{name}" {{')
        for key, value in resource.attributes.items():
            if key in ('ingress', 'egress') and value:
                for row in value:
                    lines.append(f'  {key} {{')
                    lines.extend(f'    {k} = {hcl_value(v)}' for k, v in row.items())
                    lines.append('  }')
            else:
                lines.append(f'  {key} = {hcl_value(value)}')
        lines.append('}')
    lines.append('''
resource "aws_route_table" "a" { vpc_id = aws_vpc.main.id }
resource "aws_route_table" "b" { vpc_id = aws_vpc.main.id }
resource "aws_route_table_association" "a" {
  subnet_id = aws_subnet.a.id
  route_table_id = aws_route_table.a.id
}
resource "aws_route_table_association" "b" {
  subnet_id = aws_subnet.b.id
  route_table_id = aws_route_table.b.id
}
output "placement" {
  value = {
    vpc = aws_vpc.main.id
    subnets = [aws_subnet.a.id, aws_subnet.b.id]
    groups = [aws_security_group.a.id, aws_security_group.b.id]
    instance = aws_instance.b.id
  }
}
''')
    return '\n'.join(lines)


EDGE = '''
variable "network" { type = any }
variable "target_arn" { type = string }
variable "port" { type = number }
resource "aws_lb" "entry" {
  load_balancer_type = "application"
  ip_address_type = "ipv4"
  subnets = var.network.subnets
  security_groups = [var.network.groups[0]]
}
resource "aws_lb_listener" "entry" {
  load_balancer_arn = aws_lb.entry.arn
  port = var.port
  protocol = "HTTPS"
  default_action {
    type = "forward"
    target_group_arn = var.target_arn
  }
}
'''
TARGETS = '''
variable "network" { type = any }
variable "port" { type = number }
variable "target_type" { type = string }
resource "aws_lb_target_group" "web" {
  vpc_id = var.network.vpc
  port = var.port
  protocol = "HTTP"
  ip_address_type = "ipv4"
  target_type = var.target_type
}
output "arn" { value = aws_lb_target_group.web.arn }
'''
ROLE = '''
resource "aws_iam_role" "task" {
  name = "audit-fixture-role"
  assume_role_policy = "{}"
}
output "arn" { value = aws_iam_role.task.arn }
'''
APP = '''
variable "placement" { type = any }
variable "port" { type = number }
variable "role" { type = string }
resource "aws_ecs_task_definition" "web" {
  network_mode = "awsvpc"
  execution_role_arn = var.role
  container_definitions = "[{\\"name\\":\\"web\\",\\"portMappings\\":[{\\"containerPort\\":443,\\"hostPort\\":443,\\"protocol\\":\\"tcp\\"}]}]"
}
resource "aws_ecs_service" "web" {
  launch_type = "FARGATE"
  task_definition = aws_ecs_task_definition.web.arn
  network_configuration {
    subnets = [var.placement.network.subnets[SUBNET_INDEX]]
    security_groups = [var.placement.network.groups[SUBNET_INDEX]]
  }
  BACKEND
}
'''
LOAD_BALANCER = '''
load_balancer {
  target_group_arn = var.placement.target
  container_name = "web"
  container_port = var.port
}
'''
DATABASE = '''
variable "network" { type = any }
variable "port" { type = number }
resource "aws_db_subnet_group" "db" { subnet_ids = var.network.subnets }
resource "aws_db_instance" "db" {
  db_subnet_group_name = aws_db_subnet_group.db.name
  vpc_security_group_ids = [var.network.groups[1]]
  engine = "postgres"
  port = var.port
  publicly_accessible = false
  network_type = "IPV4"
  multi_az = false
}
'''


def fixture(kind='ALB_BACKEND', *, ecs=True, blocked=None):
    alb = kind != 'RDS_DIRECT'
    files = {'main.tf': '''
provider "aws" { region = "ap-northeast-2" }
variable "analysis_port" { type = number }
module "net" { source = "./net" }
''', 'net/main.tf': network_hcl(blocked), 'check.tfvars': 'analysis_port = 443'}
    if alb:
        target_type = 'ip' if ecs else 'instance'
        files['main.tf'] += f'''
module "targets" {{
  source = "./targets"
  network = module.net.placement
  port = var.analysis_port
  target_type = "{target_type}"
}}
module "edge" {{
  source = "./edge"
  network = module.net.placement
  target_arn = module.targets.arn
  port = var.analysis_port
}}
'''
        files['edge/main.tf'], files['targets/main.tf'] = EDGE, TARGETS
        if not ecs:
            files['targets/main.tf'] += '''
resource "aws_lb_target_group_attachment" "web" {
  target_group_arn = aws_lb_target_group.web.arn
  target_id = var.network.instance
  port = 443
}
'''
    else:
        files['main.tf'] += '''
module "storage" {
  source = "./storage"
  network = module.net.placement
  port = var.analysis_port
}
'''
        files['storage/main.tf'] = DATABASE
    if ecs:
        target = ', target = module.targets.arn' if alb else ''
        files['main.tf'] += f'''
module "identity" {{ source = "./identity" }}
module "app" {{
  source = "./app"
  for_each = {{ blue = {{network = module.net.placement{target}}} }}
  placement = each.value
  role = module.identity.arn
  port = var.analysis_port
}}
'''
        files['identity/main.tf'] = ROLE
        files['app/main.tf'] = (APP.replace('SUBNET_INDEX', '1' if alb else '0')
                                .replace('BACKEND', LOAD_BALANCER if alb else ''))
    app = 'module.app["blue"].aws_ecs_service.web'
    request = {
        'kind': kind, 'source_port': 49152,
        'source': {'address': 'module.edge.aws_lb.entry' if alb else app if ecs else 'module.net.aws_instance.a',
                   'subnet': 'module.net.aws_subnet.a', 'ip': '10.0.1.11' if alb or ecs else '10.0.1.10'},
        'assumptions': dict.fromkeys(('complete_config', 'complete_nacl_config', 'complete_routing_config',
                                    'assume_direct_private', 'assume_tracked_response'), True),
    }
    end = {'address': app if alb and ecs else 'module.net.aws_instance.b' if alb else 'module.storage.aws_db_instance.db',
           'subnet': 'module.net.aws_subnet.b', 'ip': '10.0.2.20' if alb and not ecs else '10.0.2.21'}
    if alb:
        request['alb_request'] = {'kind': 'ALB_RULE', 'address': 'module.edge.aws_lb_listener.entry',
                                  'host': 'fixture.example', 'path': '/', 'complete_rules': True}
        backend = {'target_group': 'module.targets.aws_lb_target_group.web', 'destination': end,
                   'binding': app if ecs else 'module.targets.aws_lb_target_group_attachment.web'}
        if kind == 'ALB_BACKENDS':
            other = deepcopy(backend)
            other['destination']['ip'] = '10.0.2.2'
            request['backends'] = [backend, other]
        else:
            request.update(backend)
    else:
        request['destination'] = end
    return files, request


def body(files, request):
    from base64 import b64encode
    archive = package_project_folder([{'name': path, 'content_base64': b64encode(source.encode()).decode()}
                                      for path, source in files.items()])
    return {'input_identity': 'current-workspace', 'operation': 'SEGMENT', 'mode': 'HCL_PROJECT',
            'files': archive, 'root': '.', 'tfvars': 'check.tfvars', 'request_json': json.dumps(request)}


def analyze(files, request):
    payload = body(files, request)
    before = deepcopy(payload)
    response = analyze_managed_service_upload(payload, 'current-workspace')
    assert payload == before
    assert response['layer'] == 'HYPOTHETICAL' and response['complete'] is False
    for field, status in (('runtime_state', 'NOT_OBSERVED'), ('connectivity_status', 'NOT_EVALUATED'),
                          ('authorization_status', 'UNKNOWN'), ('inventory_registration', 'NOT_PERFORMED')):
        assert response[field] == response['evaluation'][field] == status
    for value in ('10.0.', 'fixture.example', 'cp_hypothetical_service', 'audit-fixture-role', 'check.tfvars'):
        assert value not in repr(response)
    return response['evaluation']


@pytest.mark.parametrize('kind,ecs', [('ALB_BACKEND', False), ('ALB_BACKEND', True), ('RDS_DIRECT', False), ('RDS_DIRECT', True)])
@pytest.mark.parametrize('blocked,expected,stop', [(None, 'REACHABLE', None), ('request', 'BLOCKED', 'REQ04'),
                                                 ('response', 'BLOCKED', 'RET02')])
def test_module_session(kind, ecs, blocked, expected, stop):
    files, req = fixture(kind, ecs=ecs, blocked=blocked)
    result = analyze(files, req)
    assert result['status'] == 'SEGMENT_EVALUATED', result
    assert (result['segment_prediction'], result['first_blocker_step'], result['destination_port']) == (expected, stop, 443)
    assert result['source'] == req['source']['address'] and result['destination'] == req['destination']['address']
    if stop:
        steps = result['request_steps'] + result['response_steps']
        row, = [step for step in steps if step['id'] == stop]
        assert row['resource'] == 'module.net.aws_subnet.b'
        assert row['stage'] == ('NACL_INGRESS' if stop.startswith('REQ') else 'NACL_EGRESS')
        assert row['evaluation_mode'] == 'PREDICTED_PATH'


def test_backends_keep_each_hypothesis_and_its_declared_target():
    result = analyze(*fixture('ALB_BACKENDS'))
    assert result['status'] == 'BACKENDS_EVALUATED', result
    assert result['hypothesis_counts'] == {'REACHABLE': 1, 'BLOCKED': 0, 'UNKNOWN': 1}
    assert result['declared_groups'][0]['target_group'] == 'module.targets.aws_lb_target_group.web'
    assert result['backends'][1]['segment']['reason'] == 'HYPOTHETICAL_IP_OUTSIDE_USABLE_SUBNET'


@pytest.mark.parametrize('case', ['remote', 'implicit_tfvars', 'forged_reference', 'scope_override',
                                  'duplicate_provider', 'sensitive_input', 'unresolved_port'])
def test_unresolved_project_cannot_produce_policy_prediction(case):
    files, req = fixture()
    if case == 'remote':
        files['main.tf'] = files['main.tf'].replace('"./edge"', '"vendor/edge/aws"')
    if case == 'implicit_tfvars':
        files['ignored.auto.tfvars'] = 'analysis_port = 5432'
    if case == 'forged_reference':
        files['edge/main.tf'] = EDGE.replace('var.target_arn', 'module.targets.aws_lb_target_group.web.arn')
    if case == 'scope_override':
        files['edge/main.tf'] = 'provider "aws" { region = "us-east-1" }\n' + EDGE
    if case == 'duplicate_provider':
        requirements = 'terraform { required_providers { aws = { source = "hashicorp/aws" } } }\n'
        files['edge/first.tf'] = requirements
        files['edge/second.tf'] = requirements
    if case == 'sensitive_input':
        files['main.tf'] = files['main.tf'].replace('type = number }', 'type = number\n sensitive = true }')
    if case == 'unresolved_port':
        files['check.tfvars'] = 'analysis_port = 65536'
    result = analyze(files, req)
    assert result['reason'] == 'LOCAL_MODULE_CONTEXT_UNCONFIRMED', result
    assert result['segment_prediction'] == 'UNKNOWN' and result['request_steps'] == result['response_steps'] == []


def test_missing_network_coverage_and_missing_tracking_are_independent():
    files, req = fixture()
    req['assumptions']['assume_tracked_response'] = False
    result = analyze(files, req)
    assert result['status'] == 'SEGMENT_EVALUATED' and result['segment_prediction'] == 'UNKNOWN'
    files['net/main.tf'] = files['net/main.tf'].split('resource "aws_route_table_association" "a"')[0] + (
        'output "placement"' + files['net/main.tf'].split('output "placement"', 1)[1])
    result = analyze(files, req)
    assert result['reason'] == 'EXPLICIT_NETWORK_POLICY_COVERAGE_REQUIRED'


def test_module_addresses_require_a_project_and_an_exact_instance():
    files, req = fixture()
    payload = body(files, req)
    resources, _, snapshot = load_project_snapshot(payload['files'][0], root='.', tfvars='check.tfvars')
    assert snapshot['hcl_resolution']['closed_local_modules'] is True and snapshot['analysis_restricted'] is True
    result = evaluate_hcl_service_segment(resources, payload['request_json'].encode())
    assert result['reason'] == 'UNSUPPORTED_ROOT_CONTEXT'
    req['destination']['address'] = 'module.app["other"].aws_ecs_service.web'
    assert analyze(files, req)['reason'] == 'ENDPOINT_DECLARATION_UNRESOLVED'


def test_source_fingerprint_binds_selected_root_and_input_values():
    files, req = fixture()
    selected = body(files, req)
    original = analyze_managed_service_upload(selected, 'current-workspace')
    changed = analyze_managed_service_upload(body(dict(files, **{'check.tfvars': 'analysis_port = 5432'}), req),
                                             'current-workspace')
    assert changed['source_identity'] != original['source_identity']
    assert changed['request_identity'] == original['request_identity']
    for replacement in ({'input_identity': 'old-workspace'}, {'root': 'invalid'}, {'mode': 'PLAN'},
                        {'operation': 'EVALUATE'}, {'closed_local_modules': True}, {'files': []}):
        with pytest.raises(ValueError):
            analyze_managed_service_upload(selected | replacement, 'current-workspace')
