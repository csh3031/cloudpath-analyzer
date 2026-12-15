"""Exercise real HCL module boundaries through topology and path selection."""

import pytest

from backend.iac.managed_services import project_hcl_services
from backend.iac.trace_path_selection import select_trace_path
from test_a10_route_associations import upload


NETWORK = '''
resource "aws_vpc" "lab" { cidr_block = "10.251.0.0/16" }
resource "aws_subnet" "first" {
  cidr_block = "10.251.1.0/24"
  vpc_id = aws_vpc.lab.id
}
resource "aws_subnet" "second" {
  cidr_block = "10.251.2.0/24"
  vpc_id = aws_vpc.lab.id
}
resource "aws_security_group" "workload" { vpc_id = aws_vpc.lab.id }
resource "aws_iam_role" "worker" {
  name = "fixture-role"
  assume_role_policy = "{}"
}
output "bundle" {
  value = {
    subnet_ids = [aws_subnet.first.id, aws_subnet.second.id]
    security_group_ids = [aws_security_group.workload.id]
    role_arn = aws_iam_role.worker.arn
  }
}
'''

WORKLOADS = '''
variable "placement" { type = any }
resource "aws_ecs_cluster" "lab" { name = "ecs-fixture" }
resource "aws_ecs_task_definition" "lab" {
  family = "ecs-fixture"
  network_mode = "awsvpc"
  execution_role_arn = var.placement.role_arn
  container_definitions = "[]"
}
resource "aws_ecs_service" "lab" {
  name = "ecs-fixture"
  cluster = aws_ecs_cluster.lab.arn
  task_definition = aws_ecs_task_definition.lab.arn
  network_configuration {
    subnets = var.placement.subnet_ids
    security_groups = [var.placement.security_group_ids[0]]
  }
}
resource "aws_eks_cluster" "lab" {
  name = "eks-fixture"
  role_arn = var.placement.role_arn
  vpc_config {
    subnet_ids = var.placement.subnet_ids
    security_group_ids = var.placement.security_group_ids
  }
}
'''


def workload_input(network=NETWORK, workloads=WORKLOADS):
    return {
        'main.tf': '''
module "network" { source = "./network" }
module "workloads" {
  source = "./workloads"
  for_each = { group = module.network.bundle }
  placement = each.value
}
''',
        'network/main.tf': network,
        'workloads/main.tf': workloads,
    }


def relationship(app, address, path):
    rows = app.snapshot['iac_common_model']['managed_services']['resources']
    row = next(item for item in rows if item['address'] == address)
    return next(edge for edge in row['relationships'] if edge['path'] == path)


def test_workload_module_preserves_lists_and_role_identity():
    app = upload(workload_input())
    prefix = 'module.workloads["group"].'
    subnets = ['module.network.aws_subnet.first', 'module.network.aws_subnet.second']
    security_groups = ['module.network.aws_security_group.workload']
    role = ['module.network.aws_iam_role.worker']
    for address, path, expected in (
        ('aws_ecs_service.lab', 'network_configuration.*.subnets', subnets),
        ('aws_ecs_service.lab', 'network_configuration.*.security_groups', security_groups),
        ('aws_ecs_task_definition.lab', 'execution_role_arn', role),
        ('aws_eks_cluster.lab', 'vpc_config.*.subnet_ids', subnets),
        ('aws_eks_cluster.lab', 'vpc_config.*.security_group_ids', security_groups),
        ('aws_eks_cluster.lab', 'role_arn', role),
    ):
        edge = relationship(app, prefix + address, path)
        assert edge['targets'] == expected and edge['evidence'] == 'HCL_EXACT_DECLARATION_CANDIDATE'
    assert app.snapshot['analysis_restricted'] is True
    rows = project_hcl_services(app.resources)['resources']
    eks = next(row for row in rows if row['address'] == prefix + 'aws_eks_cluster.lab')
    assert next(edge for edge in eks['relationships'] if edge['path'] == 'role_arn')['targets'] == []


@pytest.mark.parametrize('value', [
    '[var.placement.subnet_ids[0], "subnet-unobserved"]',
    'var.placement.security_group_ids',
    '[module.network.aws_subnet.first.id]',
    '[aws_subnet.first.id]',
])
def test_invalid_workload_lists_cannot_partially_bind(value):
    source = WORKLOADS.replace('subnets = var.placement.subnet_ids', f'subnets = {value}', 1)
    app = upload(workload_input(workloads=source))
    edge = relationship(app, 'module.workloads["group"].aws_ecs_service.lab', 'network_configuration.*.subnets')
    assert edge['targets'] == [] and app.snapshot['analysis_restricted'] is True


def test_sensitive_module_output_leaves_symbolic_repetition_unresolved():
    app = upload(workload_input(network=NETWORK.replace('output "bundle" {', 'output "bundle" {\n sensitive = true')))
    call = next(row for row in app.snapshot['module_calls'] if row['address'] == 'module.workloads')
    assert call['status'] == 'UNRESOLVED'
    assert not any(r.id.startswith('module.workloads') for r in app.resources)


def test_repeated_module_output_cannot_supply_its_own_keys():
    app = upload({'main.tf': '''
module "loop" {
  source = "./loop"
  for_each = { any = module.loop["any"].reference }
}
''', 'loop/main.tf': NETWORK + '\noutput "reference" { value = aws_vpc.lab.id }\n'
                   + 'resource "aws_instance" "anchor" {}\n',
                  'anchor.tf': 'resource "aws_vpc" "anchor" { cidr_block = "10.253.0.0/16" }\n'})
    assert app.snapshot['module_calls'] == [{'address': 'module.loop', 'status': 'UNRESOLVED'}]
    assert 'Unresolved local Module repetition' in app.snapshot['warnings']
    assert all(not r.id.startswith('module.loop.') for r in app.resources)


PEER_NETWORK = '''
variable "cidr" { type = string }
variable "subnet" { type = string }
variable "ip" { type = string }
resource "aws_vpc" "lab" { cidr_block = var.cidr }
resource "aws_subnet" "lab" {
  vpc_id = aws_vpc.lab.id
  cidr_block = var.subnet
}
resource "aws_instance" "endpoint" {
  subnet_id = aws_subnet.lab.id
  private_ip = var.ip
}
output "vpc" { value = aws_vpc.lab.id }
output "subnet_id" { value = aws_subnet.lab.id }
'''


def peer_input(wrong_peer=False):
    peer = 'module.left.vpc' if wrong_peer else 'module.right.vpc'
    return {
        'main.tf': f'''
module "left" {{
  source = "./network"
  cidr = "10.251.0.0/16"
  subnet = "10.251.1.0/24"
  ip = "10.251.1.10"
}}
module "right" {{
  source = "./network"
  cidr = "10.252.0.0/16"
  subnet = "10.252.1.0/24"
  ip = "10.252.1.20"
}}
module "peer" {{
  source = "./peer"
  requester = module.left.vpc
  accepter = {peer}
}}
module "routing" {{
  source = "./routing"
  for_each = {{
    left = {{ vpc = module.left.vpc, subnet = module.left.subnet_id, destination = "10.252.0.0/16" }}
    right = {{ vpc = module.right.vpc, subnet = module.right.subnet_id, destination = "10.251.0.0/16" }}
  }}
  network = each.value
  peer_id = module.peer.id
}}
''',
        'network/main.tf': PEER_NETWORK,
        'peer/main.tf': '''
variable "requester" { type = string }
variable "accepter" { type = string }
resource "aws_vpc_peering_connection" "link" {
  vpc_id = var.requester
  peer_vpc_id = var.accepter
}
output "id" { value = aws_vpc_peering_connection.link.id }
''',
        'routing/main.tf': '''
variable "network" { type = any }
variable "peer_id" { type = string }
resource "aws_route_table" "lab" {
  vpc_id = var.network.vpc
  route {
    cidr_block = var.network.destination
    vpc_peering_connection_id = var.peer_id
  }
}
resource "aws_route_table_association" "lab" {
  subnet_id = var.network.subnet
  route_table_id = aws_route_table.lab.id
}
''',
    }


@pytest.mark.parametrize('wrong_peer', [False, True])
def test_peer_selection_checks_module_output_sides_and_both_routes(wrong_peer):
    app = upload(peer_input(wrong_peer))
    peer = 'module.peer.aws_vpc_peering_connection.link'
    assert relationship(app, peer, 'vpc_id')['targets'] == ['module.left.aws_vpc.lab']
    other_side = 'left' if wrong_peer else 'right'
    assert relationship(app, peer, 'peer_vpc_id')['targets'] == [f'module.{other_side}.aws_vpc.lab']
    result = select_trace_path(app, {'source': 0, 'destination': 1, 'protocol': 'tcp', 'source_port': 41000,
                                     'destination_port': 443, 'input_identity': app.identity})
    assert result['mode'] == (None if wrong_peer else 'peering')
    if not wrong_peer:
        assert result['target'] == peer


def test_tgw_selection_uses_the_identity_forwarded_by_both_route_modules():
    source = peer_input()
    source['peer/main.tf'] = '''
variable "requester" { type = string }
variable "accepter" { type = string }
resource "aws_ec2_transit_gateway" "hub" {}
output "id" { value = aws_ec2_transit_gateway.hub.id }
'''
    source['routing/main.tf'] = source['routing/main.tf'].replace('vpc_peering_connection_id', 'transit_gateway_id')
    app = upload(source)
    result = select_trace_path(app, {'source': 0, 'destination': 1, 'protocol': 'tcp', 'source_port': 41000,
                                     'destination_port': 443, 'input_identity': app.identity})
    assert result['mode'] == 'tgw'
    assert result['target'] == 'module.peer.aws_ec2_transit_gateway.hub'


def test_iam_attachment_keeps_module_role_name_and_policy_arn_as_declarations():
    app = upload({
        'main.tf': '''
module "identities" { source = "./identities" }
module "binding" {
  source = "./binding"
  bundle = module.identities.bundle
}
''',
        'identities/main.tf': '''
resource "aws_iam_role" "lab" {
  name = "fixture-role"
  assume_role_policy = "{}"
}
resource "aws_iam_policy" "lab" {
  name = "fixture-policy"
  policy = "{}"
}
output "bundle" {
  value = { role = aws_iam_role.lab.name, policy = aws_iam_policy.lab.arn }
}
''',
        'binding/main.tf': '''
variable "bundle" { type = any }
resource "aws_iam_role_policy_attachment" "lab" {
  role = var.bundle.role
  policy_arn = var.bundle.policy
}
''',
    })
    model = app.snapshot['iac_common_model']['iam_declarations']
    attachment = next(r for r in model['resources'] if r['address'] == 'module.binding.aws_iam_role_policy_attachment.lab')
    assert {c['field']: c['target'] for c in attachment['relationship_candidates']} == {
        'role': 'module.identities.aws_iam_role.lab', 'policy_arn': 'module.identities.aws_iam_policy.lab',
    }
    assert model['authorization_status'] == 'NOT_EVALUATED'
