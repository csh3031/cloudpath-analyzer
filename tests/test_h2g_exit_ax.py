"""H2 exit regressions using actual HCL and synthetic, supplied Plan/schema."""
from copy import deepcopy
import json

import hcl2
import pytest

from backend.iac.dynamic_declaration import audit_hcl_dynamic_document
from backend.iac.integrated_declaration_evidence import integrated_comparison
from backend.iac.plan_adapter import load_plan
from backend.iac.terraform_parser import clean_value, resolve_root_documents
from backend.iac.upload_snapshot import load_snapshot
from test_h2g_integrated_i import nest
from test_h2g_integrated_k import inputs
from test_h2g_module_provider_evidence import inputs as inactive_inputs
from test_h2g_session_projection import request_data
from test_module_session import hcl_body, hcl_file, zip_bytes


@pytest.mark.parametrize('repetition', ['count = 0', 'for_each = {}'])
@pytest.mark.parametrize(('expr', 'finding'), [
    ('var.known[0]', None),
    ('var.missing[0]', 'UNDECLARED_INACTIVE_VARIABLE'),
    ('concat(var.known, local.missing)', 'UNDECLARED_INACTIVE_LOCAL'),
    ('"var.missing"', None),
    ('{ wrong = true }', 'LITERAL_ATTRIBUTE_TYPE_MISMATCH'),
    ('["10.0.0.0/16"]', 'LITERAL_ATTRIBUTE_TYPE_MISMATCH'),
    ('"prefix-${var.missing}"', 'INACTIVE_EXPRESSION_UNVERIFIED'),
])
def test_inactive_actual_template(repetition, expr, finding):
    hcl = f'''
variable "known" {{ default = ["10.0.0.0/16"] }}
resource "aws_vpc" "empty" {{
  {repetition}
  cidr_block = {expr}
}}
resource "aws_vpc" "active" {{ cidr_block = "10.1.0.0/16" }}
'''
    doc = hcl2.loads(hcl)
    before = deepcopy(doc)
    schema = {'attributes': {'cidr_block': {'type': 'string', 'required': True}}}
    result = audit_hcl_dynamic_document([doc], 'aws_vpc', 'empty', schema)
    assert result['findings'] == ([finding] if finding else [])
    assert result['activity'] == 'INACTIVE_DECLARATION_ONLY'
    assert result['terraform_validation'] == result['provider_validation'] == 'NOT_PERFORMED'
    assert not result['session_admission_changed'] and doc == before
    resources, _, _ = load_snapshot([zip_bytes({'main.tf': hcl})], root='.')
    assert [resource.id for resource in resources] == ['aws_vpc.active']


@pytest.mark.parametrize(('expr', 'finding'), [
    ('var.absent[0]', 'UNDECLARED_INACTIVE_VARIABLE'),
    ('{ wrong = true }', 'LITERAL_ATTRIBUTE_TYPE_MISMATCH'),
])
def test_inactive_comparison_inherits_module_zero(expr, finding):
    from backend.iac.module_provider_evidence import compare_module_providers
    project, plan, schema = inactive_inputs()
    resource = hcl2.loads(f'resource "aws_vpc" "v" {{ cidr_block = {expr} }}')['resource']
    project['child'][0]['resource'] = resource
    aws = schema['provider_schemas']['registry.terraform.io/hashicorp/aws']
    aws['resource_schemas']['aws_vpc']['block']['attributes']['cidr_block']['type'] = 'string'
    result = compare_module_providers(project, plan, schema)
    row = next(r for r in result['rows'] if r['address'] == 'module.unused.aws_vpc.v')
    assert row['hcl_activity'] == 'LITERAL_ZERO_DECLARATION'
    assert row['hcl_schema_comparison'] == 'STATIC_TEMPLATE_FIELD_GAPS'
    assert row['hcl_template_findings'] == [finding]


def test_actual_root_legacy_literal_index():
    doc = hcl2.loads('''
locals {
  rows = [{ cidrs = ["10.0.0.0/16", "10.1.0.0/16"] }, { cidrs = ["10.2.0.0/16"] }]
}
resource "aws_vpc" "selected" { cidr_block = local.rows.*.cidrs[0][1] }
''')
    resolved, _ = resolve_root_documents([doc])
    resource = next(iter(resolved[0]['resource'][0].values()))
    assert next(value for key, value in resource.items() if clean_value(key)=='selected')['cidr_block'] == '10.1.0.0/16'


@pytest.mark.parametrize(('form', 'expected'), [('.*', [0, 1]), ('[*]', [0, 2])])
def test_actual_legacy_splat_index_binding(form, expected):
    root = '''
resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "s" {
  vpc_id = aws_vpc.v.id
  cidr_block = "10.0.1.0/24"
}
resource "aws_security_group" "g" {
  count = 3
  vpc_id = aws_vpc.v.id
}
locals {
  rows = [
    { groups = [aws_security_group.g[0].id, aws_security_group.g[1].id] },
    { groups = [aws_security_group.g[2].id, aws_security_group.g[1].id] }
  ]
}
module "peer" {
  source = "./peer"
  subnet = aws_subnet.s.id
  groups = local.rows''' + form + '''.groups[0]
}
'''
    child = '''
variable "subnet" { type = string }
variable "groups" { type = list(string) }
resource "aws_instance" "x" {
  subnet_id = var.subnet
  private_ip = "10.0.1.10"
  vpc_security_group_ids = var.groups
}
'''
    entries = [zip_bytes({'main.tf': root, 'peer/main.tf': child})]
    original = deepcopy(entries)
    resources, _, _ = load_snapshot(entries, root='.')
    instance = next(r for r in resources if r.id == 'module.peer.aws_instance.x')
    assert instance.attributes['vpc_security_group_ids'] == [
        '${aws_security_group.g[' + str(index) + '].id}' for index in expected
    ]
    assert entries == original


@pytest.mark.parametrize(('source', 'expected'), [
    ('aws_security_group.g.*.id', ['${aws_security_group.g[0].id}', '${aws_security_group.g[1].id}']),
    ('aws_security_group.g.*.id[4]', '${cloudpath_unresolved.module_value}'),
])
def test_actual_legacy_counted_resource(source, expected):
    files = {
        'main.tf': '''
resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "s" {
  vpc_id = aws_vpc.v.id
  cidr_block = "10.0.1.0/24"
}
resource "aws_security_group" "g" {
  count = 2
  vpc_id = aws_vpc.v.id
}
module "peer" {
  source = "./peer"
  subnet = aws_subnet.s.id
  groups = ''' + source + '''
}
''',
        'peer/main.tf': '''
variable "subnet" { type = string }
variable "groups" { type = list(string) }
resource "aws_instance" "x" {
  subnet_id = var.subnet
  private_ip = "10.0.1.10"
  vpc_security_group_ids = var.groups
}
''',
    }
    resources, _, snapshot = load_snapshot([zip_bytes(files)], root='.')
    instances = [r for r in resources if r.id == 'module.peer.aws_instance.x']
    if isinstance(expected, list):
        assert instances[0].attributes['vpc_security_group_ids'] == expected
    else:
        assert snapshot['analysis_restricted']
        assert all(r.attributes['vpc_security_group_ids'] == expected for r in instances)


def _fixture_hcl(doc):
    """Render the fixture's network blocks with the existing test renderer."""
    doc = deepcopy(doc)
    terraform = doc.pop('terraform')
    assert terraform
    preamble = 'terraform { required_providers { aws = { source = "hashicorp/aws" } } }\n'
    data = doc.pop('data', [])
    calls = doc.pop('module', [])
    for provider in doc.get('provider', []):
        for key, value in provider['aws'].items():
            provider['aws'][key] = clean_value(value)
    output = [preamble, hcl_file(doc)]
    for block in data:
        for kind, resources in block.items():
            for name, attrs in resources.items():
                output.append(f'data "{kind}" "{name}" {{\n{hcl_body(attrs)}\n}}')
    for block in calls:
        for name, attrs in block.items():
            mapping = attrs.pop('providers')
            assert mapping == {'aws': '${aws}'}
            output.append(f'module "{name}" {{\nproviders = {{ aws = aws }}\n{hcl_body(attrs)}\n}}')
    return '\n'.join(output)


def _cross_scope(hcl, plan, data, declaration, form):
    data['id'] = '${var.selector}'
    declaration['expressions']['id'] = {'references': ['var.selector']}
    cfg = plan['configuration']['root_module']
    source = next(r for r in hcl['resource'] if 'a' in r.get('aws_instance', {}))
    hcl['resource'].remove(source)
    source['aws_instance']['a']['vpc_security_group_ids'] = ['${var.security_group}']
    next(r for r in cfg['resources'] if r['address']=='aws_instance.a')['expressions']['vpc_security_group_ids'] = {
        'references': ['var.security_group']}
    child = {
        'terraform': hcl['terraform'], 'resource': [source], 'data': hcl.pop('data'),
        'variable': [{'selector': {'type': '${string}'}}, {'security_group': {'type': '${string}'}}],
    }
    hcl['module'] = [{'net': {'source': './net', 'providers': {'aws': '${aws}'},
                             'selector': '${aws_subnet.a.id}', 'security_group': '${aws_security_group.a.id}'}}]
    child_cfg, child_plan = nest(plan, lambda row: row['mode']=='data' or row['address']=='aws_instance.a')
    child_cfg['variables'] = {'selector': {}, 'security_group': {}}
    call = cfg['module_calls']['net']
    call['expressions'] = {
        'selector': {'references': ['aws_subnet.a.id', 'aws_subnet.a']},
        'security_group': {'references': ['aws_security_group.a.id']},
    }
    scope = 'module.net'
    if form in ('count', 'map'):
        field, value, suffix = ('count', 1, '[0]') if form == 'count' else ('for_each', {'west': True}, '["west"]')
        hcl['module'][0]['net'][field] = value
        call[field+'_expression'] = {'constant_value': value}
        scope += suffix
        child_plan['address'] = scope
        for row in child_plan['resources']:
            row['address'] = row['address'].replace('module.net.', scope+'.', 1)
        for row in plan['resource_changes']:
            if row.get('module_address') == 'module.net':
                row['module_address'] = scope
                row['address'] = row['address'].replace('module.net.', scope+'.', 1)
    return child, call, scope+'.aws_instance.a'


@pytest.mark.parametrize(('form', 'fault', 'port', 'complete', 'prediction'), [
    ('fixed', None, 443, True, 'REACHABLE'),
    ('count', None, 5432, True, 'BLOCKED'),
    ('map', None, 443, False, 'UNKNOWN'),
    ('fixed', 'wrong_parent', 443, True, None),
    ('fixed', 'wrong_hint', 443, True, None),
    ('count', 'bad_index', 443, True, None),
    ('map', 'sensitive', 443, True, None),
    ('fixed', 'external_id', 443, True, None),
])
def test_actual_cross_scope_data(form, fault, port, complete, prediction):
    hcl, doc, schema, data, row, declared = inputs(alias=False)
    child, call, endpoint = _cross_scope(hcl, doc, data, declared, form)
    argument = hcl['module'][0]['net']
    if fault == 'wrong_parent':
        argument['selector'] = '${aws_subnet.b.id}'
        call['expressions']['selector'] = {'references': ['aws_subnet.b.id']}
    elif fault == 'wrong_hint':
        call['expressions']['selector'] = {'references': ['aws_subnet.b.id']}
    elif fault == 'bad_index':
        argument['selector'] = '${aws_subnet.a[1].id}'
        call['expressions']['selector'] = {'references': ['aws_subnet.a[1].id']}
    elif fault in ('sensitive', 'external_id'):
        change = next(r['change'] for r in doc['resource_changes'] if r['mode']=='data')
        if fault == 'sensitive':
            change['after_sensitive'] = {'id': True}
        else:
            row['values']['id'] = change['after']['id'] = 'subnet-unproven'
    _compare(hcl, child, doc, schema, prediction, source=endpoint, port=port, complete=complete)


@pytest.mark.parametrize('fault', [None, 'used', 'region', 'hcl_only', 'unmodeled'])
def test_actual_unused_provider(fault):
    hcl, doc, schema, *_ = inputs(alias=False)
    hcl['provider'].append({'aws': {'alias': 'secondary', 'region': 'ap-northeast-2'}})
    providers = doc['configuration']['provider_config']
    if fault != 'hcl_only':
        providers['aws.secondary'] = deepcopy(providers['aws'])
        providers['aws.secondary']['alias'] = 'secondary'
    if fault == 'used':
        resource = next(x['aws_subnet']['b'] for x in hcl['resource'] if 'b' in x.get('aws_subnet', {}))
        resource['provider'] = '${aws.secondary}'
        cfg = doc['configuration']['root_module']['resources']
        next(x for x in cfg if x['address']=='aws_subnet.b')['provider_config_key'] = 'aws.secondary'
    elif fault == 'region':
        hcl['provider'][-1]['aws']['region'] = 'us-east-1'
    elif fault == 'unmodeled':
        hcl['provider'][-1]['aws']['profile'] = 'unmodeled'
    projection, plan = _compare(hcl, None, doc, schema, None if fault else 'REACHABLE')
    assert plan[2]['analysis_restricted'] is (fault != 'hcl_only')
    assert plan[2]['plan_context_evidence']['status'] == (
        'SUPPLIED_STATIC_CONTEXT_MATCH' if fault == 'hcl_only' else 'RESTRICTED')
    if fault is None:
        assert projection['unused_corroborated_provider_configurations'] == 1


def _compare(hcl, child, doc, schema, prediction, *, source='aws_instance.a', port=443, complete=True):
    files = {'main.tf': _fixture_hcl(hcl)}
    if child is not None:
        files['net/main.tf'] = _fixture_hcl(child)
    entries = [zip_bytes(files)]
    raw = json.dumps(doc).encode()
    left, right = load_snapshot(entries, root='.'), load_plan(raw)
    before = deepcopy((left, right, entries, schema, doc))
    result = integrated_comparison(
        left, right, entries, raw, schema, root='.',
        session=request_data(source_resource=source, destination_resource='aws_instance.b',
                             destination_port=port, complete_config=complete),
    )
    assert (left, right, entries, schema, doc) == before
    projection = result['supplied_hcl_data_projection']
    assert left[2]['analysis_restricted']
    assert not projection['session_admission_changed'] and not projection['live_observation']
    assert projection['account_region_identity']=='NOT_VERIFIED'
    if prediction is None:
        assert projection['status']=='RESTRICTED' and 'direct_session' not in projection
    else:
        assert projection['status']=='SUPPLIED_STATIC_RELATIONS_MATCH', projection
        assert projection['corroborated_data_instances']==projection['corroborated_consumer_fields']==1
        direct = projection['direct_session']
        assert direct['hcl']['prediction']==direct['plan']['prediction']==prediction, direct
    return projection, right
