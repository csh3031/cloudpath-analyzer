"""Use Terraform ZIP associations in forward and return route selection."""

import base64
from dataclasses import replace

import pytest

from backend.analyzer.forwarding_analyzer import trace_forwarding
from backend.analyzer.routing_analyzer import analyze_route, find_route_table
from backend.iac.upload_snapshot import package_project_folder
from backend.models.diagnostics import CommunicationScenario
from scripts.serve_cloudpath import FLAGS, load_web_app


SUBNETS = {
    'public': '10.245.11.0/24', 'public_second': '10.245.2.0/24',
    'private': '10.245.3.0/24', 'private_second': '10.245.40.0/24',
}
PUBLIC_TABLE = 'module.routing.aws_route_table.tf_pub_rt'
PRIVATE_TABLE = 'module.routing.aws_route_table.tf_pri_rt'
SOURCE = {
    'main.tf': '''
module "network" { source = "./modules/network" }
module "routing" {
  source = "./modules/routing"
  vpc_id = module.network.vpc_id
  igw_id = module.network.igw_id
  public_subnet_id = module.network.subnet_ids[keys(module.network.subnet_ids)[0]]
  pub_subnets = { for i, cidr in keys(module.network.subnet_ids) : cidr => module.network.subnet_ids[cidr] if i < 2 }
  pri_subnets = { for i, cidr in keys(module.network.subnet_ids) : cidr => module.network.subnet_ids[cidr] if i >= 2 }
}
resource "aws_security_group" "session" {
  vpc_id = module.network.vpc_id
  ingress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    cidr_blocks = ["10.245.0.0/16"]
  }
  egress {
    from_port = 0
    to_port = 0
    protocol = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "public" {
  subnet_id = module.network.subnet_ids["10.245.11.0/24"]
  private_ip = "10.245.11.10"
  vpc_security_group_ids = [aws_security_group.session.id]
}
resource "aws_instance" "private" {
  subnet_id = module.network.subnet_ids["10.245.3.0/24"]
  private_ip = "10.245.3.20"
  vpc_security_group_ids = [aws_security_group.session.id]
}
''',
    'modules/network/main.tf': '''
resource "aws_vpc" "lab" { cidr_block = "10.245.0.0/16" }
resource "aws_internet_gateway" "internet" { vpc_id = aws_vpc.lab.id }
output "vpc_id" { value = aws_vpc.lab.id }
output "igw_id" { value = aws_internet_gateway.internet.id }
resource "aws_route_table" "main" { vpc_id = aws_vpc.lab.id }
resource "aws_main_route_table_association" "main" {
  vpc_id = aws_vpc.lab.id
  route_table_id = aws_route_table.main.id
}
''' + '\n'.join(f'''resource "aws_subnet" "{name}" {{
  vpc_id = aws_vpc.lab.id
  cidr_block = "{cidr}"
}}''' for name, cidr in SUBNETS.items()) + '\noutput "subnet_ids" {\n value = {\n' + '\n'.join(
        f'  "{cidr}" = aws_subnet.{name}.id' for name, cidr in SUBNETS.items()) + '\n }\n}\n',
    'modules/routing/main.tf': '''
variable "vpc_id" { type = string }
variable "igw_id" { type = string }
variable "public_subnet_id" { type = string }
variable "pub_subnets" { type = any }
variable "pri_subnets" { type = any }
resource "aws_eip" "nat" { domain = "vpc" }
resource "aws_nat_gateway" "nat" {
  subnet_id = var.public_subnet_id
  allocation_id = aws_eip.nat.id
}
resource "aws_route_table" "tf_pub_rt" {
  vpc_id = var.vpc_id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = var.igw_id
  }
}
resource "aws_route_table" "tf_pri_rt" {
  vpc_id = var.vpc_id
  route {
    cidr_block = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.nat.id
  }
}
resource "aws_route_table_association" "tf_pub_rt_ass" {
  for_each = var.pub_subnets
  subnet_id = each.value
  route_table_id = aws_route_table.tf_pub_rt.id
}
resource "aws_route_table_association" "tf_pri_rt_ass" {
  for_each = var.pri_subnets
  subnet_id = each.value
  route_table_id = aws_route_table.tf_pri_rt.id
}
''',
}


def subnet_address(name):
    return f'module.network.aws_subnet.{name}'


def upload(sources=SOURCE):
    files = package_project_folder([
        {'name': path, 'content_base64': base64.b64encode(source.encode()).decode('ascii')}
        for path, source in sources.items()
    ])
    return load_web_app(files, root='.')


def test_known_map_associations_drive_web_request_and_response():
    app = upload()
    assert app.snapshot['analysis_restricted'] is False
    rows = [row for row in app.snapshot['iac_common_model']['resources']
            if row['kind'] == 'aws_route_table_association']
    expected = {}
    for name, cidr in SUBNETS.items():
        side = 'pub' if name.startswith('public') else 'pri'
        address = f'module.routing.aws_route_table_association.tf_{side}_rt_ass["{cidr}"]'
        expected[address] = {'subnet_id': [subnet_address(name)],
                             'route_table_id': [PUBLIC_TABLE if side == 'pub' else PRIVATE_TABLE]}
    assert {row['address']: {edge['field']: edge['targets'] for edge in row['relationships']
                             if edge['evidence'] == 'EXACT_HCL_DECLARATION_LINK'} for row in rows} == expected
    endpoints = {entry['resource']: idx for idx, entry in enumerate(app.endpoints)}
    outcome = app.analyze({**{flag: True for flag in FLAGS}, 'input_identity': app.identity,
                           'source': endpoints['aws_instance.public'], 'destination': endpoints['aws_instance.private'],
                           'protocol': 'tcp', 'source_port': 41000, 'destination_port': 443})
    request = outcome['forwarding']['route_lookups']
    response = outcome['session_trace']['response']['forwarding']['route_lookups']
    assert [(item['subnet'], item['route_table']) for item in request] == [(subnet_address('public'), PUBLIC_TABLE)]
    assert [(item['subnet'], item['route_table']) for item in response] == [(subnet_address('private'), PRIVATE_TABLE)]


@pytest.mark.parametrize(('source', 'address', 'tables', 'stages'), [
    ('public', '10.245.11.10', [PUBLIC_TABLE], ['INTERNET_GATEWAY']),
    ('private', '10.245.3.20', [PRIVATE_TABLE, PUBLIC_TABLE], ['NAT_GATEWAY', 'INTERNET_GATEWAY']),
])
def test_outbound_route_uses_each_subnets_explicit_table(source, address, tables, stages):
    app = upload()
    scenario = CommunicationScenario(subnet_address(source), '198.51.100.10',
                                     source_resource=f'aws_instance.{source}', source_ip=address)
    outcome = trace_forwarding(app.resources, scenario, complete_routing_config=True)
    assert outcome['status'] == 'PARTIAL'
    assert [item['route_table'] for item in outcome['route_lookups']] == tables
    assert [hop['stage'] for hop in outcome['hops'] if hop['stage'] in stages] == stages


@pytest.mark.parametrize(('path', 'old', 'new'), [
    ('modules/routing/main.tf', 'variable "pub_subnets" { type = any }',
     'variable "pub_subnets" {\n type = any\n sensitive = true\n}'),
    ('main.tf', 'cidr => module.network.subnet_ids[cidr] if i < 2',
     'cidr => module.network.vpc_id if i < 2'),
    ('main.tf', 'cidr => module.network.subnet_ids[cidr] if i < 2',
     '"unsupported/key" => module.network.subnet_ids[cidr] if i == 0'),
])
def test_unknown_association_cannot_select_implicit_main(path, old, new):
    app = upload({**SOURCE, path: SOURCE[path].replace(old, new, 1)})
    assert app.snapshot['analysis_restricted'] is True
    outcome = analyze_route(app.resources, subnet_address('public'), '198.51.100.10')
    assert outcome['status'] == 'UNKNOWN'
    assert 'route_table' not in outcome
    assert find_route_table(app.resources, subnet_address('public')) is None


def test_unexpanded_association_is_not_an_explicit_selection():
    resources = upload().resources
    target = next(r for r in resources if r.id.endswith('tf_pub_rt_ass["10.245.11.0/24"]'))
    rows = [replace(r, attributes={**r.attributes, 'for_each': '${var.pending}'}) if r == target else r
            for r in resources]
    assert analyze_route(rows, subnet_address('public'), '198.51.100.10')['status'] == 'UNKNOWN'


def test_unknown_subnet_in_a_known_different_vpc_preserves_local_selection():
    source = {**SOURCE, 'main.tf': SOURCE['main.tf'] + '''
variable "other_subnet_id" { type = string }
resource "aws_vpc" "other" { cidr_block = "10.246.0.0/16" }
resource "aws_route_table" "other" { vpc_id = aws_vpc.other.id }
resource "aws_route_table_association" "other" {
  subnet_id = var.other_subnet_id
  route_table_id = aws_route_table.other.id
}
'''}
    resources = upload(source).resources
    result = analyze_route(resources, subnet_address('public'), '198.51.100.10')
    assert result['status'] == 'ROUTE_FOUND' and result['route_table'] == PUBLIC_TABLE
