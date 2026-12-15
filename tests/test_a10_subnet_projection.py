"""Check subnet output maps through the normal Terraform ZIP loader."""

import base64

import pytest

from backend.iac.resource_address import parse_reference
from backend.iac.upload_snapshot import load_snapshot, package_project_folder


SOURCE = {
    'main.tf': '''
locals {
  subnets = {
    "10.245.2.0/24" = "ap-northeast-2a"
    "10.245.40.0/24" = "ap-northeast-2d"
    "10.245.11.0/24" = "ap-northeast-2c"
    "10.245.3.0/24" = "ap-northeast-2b"
  }
}
module "network" {
  source = "./modules/network"
  subnet_map = local.subnets
}
module "route" {
  source = "./modules/route"
}
module "compute" {
  source = "./modules/compute"
  subnet_ids = [
    module.network.subnet_ids[keys(module.network.subnet_ids)[2]],
    module.network.subnet_ids[keys(module.network.subnet_ids)[3]],
  ]
  depends_on = [module.network, module.route]
}
resource "aws_instance" "bastion" {
  count = 1
  subnet_id = module.network.subnet_ids[keys(module.network.subnet_ids)[1]]
}
''',
    'modules/network/main.tf': '''
variable "subnet_map" { type = map(any) }
resource "aws_vpc" "lab" { cidr_block = "10.245.0.0/16" }
resource "aws_subnet" "lab" {
  for_each = var.subnet_map
  vpc_id = aws_vpc.lab.id
  cidr_block = each.key
  availability_zone = each.value
}
output "subnet_ids" {
  value = { for cidr, subnet in aws_subnet.lab : cidr => subnet.id }
}
''',
    'modules/route/main.tf': 'output "label" { value = "test" }\n',
    'modules/compute/main.tf': '''
variable "subnet_ids" { type = list(string) }
resource "aws_instance" "one" { subnet_id = var.subnet_ids[0] }
resource "aws_instance" "two" { subnet_id = var.subnet_ids[1] }
''',
}


def snapshot(sources):
    files = package_project_folder([
        {'name': name, 'content_base64': base64.b64encode(content.encode()).decode()}
        for name, content in sources.items()
    ])
    return load_snapshot(files, root='.')


def subnet_relationships(metadata):
    return {
        row['address']: next(edge for edge in row['relationships'] if edge['field'] == 'subnet_id')
        for row in metadata['iac_common_model']['resources'] if row['kind'] == 'aws_instance'
    }


def test_whole_cidr_keyed_subnet_map_and_ordering():
    resources, _, meta = snapshot(SOURCE)
    subnets = {item.attributes['cidr_block']: item for item in resources if item.resource_type == 'subnet'}
    assert len(subnets) == 4
    assert subnets['10.245.11.0/24'].attributes['availability_zone'] == 'ap-northeast-2c'
    for address, cidr in {
        'aws_instance.bastion[0]': '10.245.2.0/24',
        'module.compute.aws_instance.one': '10.245.3.0/24',
        'module.compute.aws_instance.two': '10.245.40.0/24',
    }.items():
        edge = subnet_relationships(meta)[address]
        assert edge['targets'] == [f'module.network.aws_subnet.lab["{cidr}"]']
        assert edge['evidence'] == 'EXACT_HCL_DECLARATION_LINK'
    call = next(call for call in meta['module_calls'] if call['address'] == 'module.compute')
    assert call['ordering_reference_count'] == 2
    assert meta['analysis_restricted'] is True


@pytest.mark.parametrize(('constraint', 'links'), [('list(any)', 3), ('list', 3), ('set(string)', 1)])
def test_module_subnet_id_collection_preserves_list_selectors(constraint, links):
    path = 'modules/compute/main.tf'
    source = {**SOURCE, path: SOURCE[path].replace('list(string)', constraint)}
    _, _, meta = snapshot(source)
    edges = subnet_relationships(meta)
    assert len(edges) == 3
    assert sum(edge['evidence'] == 'EXACT_HCL_DECLARATION_LINK' for edge in edges.values()) == links


def test_inferred_list_keeps_composite_unknown_when_an_element_needs_coercion():
    child = 'modules/compute/main.tf'
    source = {**SOURCE, child: SOURCE[child].replace('list(string)', 'list(any)'),
              'main.tf': SOURCE['main.tf'].replace('module.network.subnet_ids[keys(module.network.subnet_ids)[3]]', '5')}
    _, _, meta = snapshot(source)
    assert all(not edge['targets'] for name, edge in subnet_relationships(meta).items()
               if name.startswith('module.compute.'))


@pytest.mark.parametrize(('path', 'token', 'replacement', 'subnets'), [
    ('main.tf', '"10.245.11.0/24"', '"bad/key"', 1),
    ('main.tf', '"ap-northeast-2c"', '123', 1),
    ('modules/network/main.tf', 'type = map(any) }', 'type = map(any)\n  sensitive = true\n}', 1),
    ('modules/network/main.tf', 'subnet.id', 'subnet.unmodeled', 4),
])
def test_unmodeled_subnet_values_keep_relationships_unresolved(path, token, replacement, subnets):
    first = SOURCE[path]
    _, _, meta = snapshot({**SOURCE, path: first.replace(token, replacement, 1)})
    rows = meta['iac_common_model']['resources']
    assert sum(row['kind'] == 'aws_subnet' for row in rows) == subnets
    edges = subnet_relationships(meta)
    assert len(edges) == 3
    assert all(not edge['targets'] for edge in edges.values())
    assert meta['analysis_restricted'] is True


@pytest.mark.parametrize('ordering', ['module.missing', 'module.compute', 'module.network.subnet_ids'])
def test_unknown_ordering_does_not_expand_module(ordering):
    edited = SOURCE['main.tf'].replace('module.network, module.route]', ordering + ']')
    _, _, meta = snapshot({**SOURCE, 'main.tf': edited})
    call = next(call for call in meta['module_calls'] if call['address'] == 'module.compute')
    assert call['status'] == 'UNRESOLVED'
    assert meta['analysis_restricted'] is True


def test_subnet_cidr_address_extension_is_typed():
    cidr = '["10.1.2.0/24"]'
    assert parse_reference(f'module.one.aws_subnet.net{cidr}.id') == f'module.one.aws_subnet.net{cidr}'
    assert parse_reference(f'module.one.aws_instance.web{cidr}.id') is None
    assert parse_reference(f'module.one{cidr}.aws_subnet.net.id') is None
    assert parse_reference('aws_subnet.net["10.1.2.0/33"].id') is None
