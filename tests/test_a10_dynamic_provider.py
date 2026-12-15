"""Reconcile managed dynamic blocks with declared offline provider context."""
from copy import deepcopy

import hcl2
import pytest

from backend.iac.explicit_hcl_context import project_declared_aws_region
from backend.iac.managed_service_web import analyze_managed_service_upload
from backend.iac.upload_snapshot import load_project_snapshot
from test_a10_module_service_policies import EKS_CLUSTER, eks_files, eks_query, s3_files, s3_query, upload
from test_a10_module_service_segments import LOAD_BALANCER, body as segment_body, fixture as segment_fixture


REGIONAL_PROVIDER = 'provider "aws" { region = "ap-northeast-2" }'
NETWORK = '''
resource "aws_vpc" "policy" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "policy" {
  vpc_id = aws_vpc.policy.id
  cidr_block = "10.0.1.0/24"
}
resource "aws_security_group" "policy" { vpc_id = aws_vpc.policy.id }
'''


def eks_dynamic(collection='[var.placement]'):
    files = eks_files()
    files['main.tf'] += NETWORK
    files['main.tf'] = files['main.tf'].replace('  name = each.key', '''  name = each.key
  placement = {
    subnets = [aws_subnet.policy.id]
    groups = [aws_security_group.policy.id]
  }''')
    files['platform/main.tf'] = 'variable "placement" { type = any }\n' + files['platform/main.tf'].replace(
        '  name = var.name', '  name = var.name\n  placement = var.placement')
    child = 'platform/cluster/main.tf'
    files[child] = 'variable "placement" { type = any }\n' + files[child].replace(
        'vpc_config { endpoint_private_access = var.private }', f'''dynamic "vpc_config" {{
    for_each = {collection}
    iterator = network
    content {{
      subnet_ids = network.value.subnets
      security_group_ids = network.value.groups
      endpoint_private_access = var.private
    }}
  }}''')
    return files


def service_dynamic(*, blocked=None):
    files, request = segment_fixture(blocked=blocked)
    network = '''network_configuration {
    subnets = [var.placement.network.subnets[1]]
    security_groups = [var.placement.network.groups[1]]
  }'''
    dynamic_network = '''dynamic "network_configuration" {
    for_each = { app = var.placement.network }
    content {
      subnets = [network_configuration.value.subnets[1]]
      security_groups = [network_configuration.value.groups[1]]
    }
  }'''
    assert network in files['app/main.tf'] and LOAD_BALANCER in files['app/main.tf']
    files['app/main.tf'] = files['app/main.tf'].replace(network, dynamic_network).replace(LOAD_BALANCER, '''
dynamic "load_balancer" {
  for_each = { web = var.placement.target }
  iterator = binding
  content {
    target_group_arn = binding.value
    container_name = binding.key
    container_port = var.port
  }
}
''')
    action = '''default_action {
    type = "forward"
    target_group_arn = var.target_arn
  }'''
    assert action in files['edge/main.tf']
    files['edge/main.tf'] = files['edge/main.tf'].replace(action, '''dynamic "default_action" {
    for_each = [var.target_arn]
    content {
      type = "forward"
      target_group_arn = default_action.value
    }
  }''')
    return files, request


def policy_result(files, request):
    payload = upload(files, request)
    frozen = deepcopy(payload)
    result = analyze_managed_service_upload(payload, 'fixture')
    assert payload == frozen and result['authorization_status'] == 'UNKNOWN'
    assert result['connectivity_status'] == 'NOT_EVALUATED' and result['runtime_state'] == 'NOT_OBSERVED'
    assert 'us-east-1' not in repr(result) and 'private-value' not in repr(result)
    return result


@pytest.mark.parametrize('collection', ['[var.placement]', '{ selected = var.placement }'])
def test_eks_dynamic_preserves_exact_scope_and_subnet_links(collection):
    files = eks_dynamic(collection)
    result = policy_result(files, eks_query())
    assert result['evaluation']['policy_prediction'] == 'ALLOW_CANDIDATE', result
    assert 'project_context_issues' not in result
    payload = upload(files, eks_query())
    _, source_id, snapshot = load_project_snapshot(payload['files'][0], root='.')
    assert source_id.startswith('sha256-hcl-project-v1:')
    rows = snapshot['iac_common_model']['managed_services']['resources']
    cluster, = [row for row in rows if row['address'] == EKS_CLUSTER]
    matched = {edge['path']: edge['targets'] for edge in cluster['relationships']}
    assert matched['vpc_config.*.subnet_ids'] == ['aws_subnet.policy']
    assert matched['vpc_config.*.security_group_ids'] == ['aws_security_group.policy']
    assert cluster['configuration']['vpc_config.endpoint_private_access']['value'] is True


@pytest.mark.parametrize('blocked,decision,stop', [
    (None, 'REACHABLE', None), ('request', 'BLOCKED', 'REQ04'), ('response', 'BLOCKED', 'RET02')])
def test_ecs_and_alb_dynamic_use_declared_bidirectional_policies(blocked, decision, stop):
    files, q = service_dynamic(blocked=blocked)
    result = analyze_managed_service_upload(segment_body(files, q), 'current-workspace')
    assert 'project_context_issues' not in result
    assert result['evaluation']['segment_prediction'] == decision, result
    assert result['evaluation']['first_blocker_step'] == stop


@pytest.mark.parametrize('fault', ['empty', 'multiple', 'unknown', 'sensitive', 'wrong_type', 'literal_id',
                                  'duplicate_static', 'unsupported_field'])
def test_unproven_dynamic_block_retains_context_gate_without_partial_verdict(fault):
    collections = {'empty': '[]', 'multiple': '[var.placement, var.placement]', 'unknown': 'var.unassigned'}
    files = eks_dynamic(collections.get(fault, '[var.placement]'))
    child = 'platform/cluster/main.tf'
    if fault == 'sensitive':
        files[child] = files[child].replace('variable "placement" { type = any }',
                                           'variable "placement" { type = any\n sensitive = true }')
    elif fault == 'wrong_type':
        files[child] = files[child].replace('subnet_ids = network.value.subnets', 'subnet_ids = network.value.groups')
    elif fault == 'literal_id':
        files[child] = files[child].replace('subnet_ids = network.value.subnets', 'subnet_ids = ["subnet-12345678"]')
    elif fault == 'duplicate_static':
        files[child] = files[child].replace('dynamic "vpc_config"',
                                           'vpc_config { endpoint_private_access = true }\n dynamic "vpc_config"')
    elif fault == 'unsupported_field':
        files[child] = files[child].replace('endpoint_private_access = var.private', 'unmodeled = var.private')
    result = policy_result(files, eks_query())
    assert 'DYNAMIC_BLOCK_UNRESOLVED' in result['project_context_issues']
    assert result['evaluation']['status'] == 'UNKNOWN' and result['evaluation']['directions'] == []
    payload = upload(files, eks_query())
    resources, _, snapshot = load_project_snapshot(payload['files'][0], root='.')
    cluster, = [row for row in resources if row.id == EKS_CLUSTER]
    assert 'dynamic' in cluster.attributes and snapshot['hcl_resolution']['closed_local_modules'] is False
    assert 'vpc_config' not in cluster.attributes or fault == 'duplicate_static'


def region_policy_files(source='local'):
    files = s3_files()
    definitions = 'variable "analysis_region" { type = string }\n'
    reference = 'var.analysis_region'
    if source == 'local':
        definitions += 'locals { region_for_analysis = var.analysis_region }\n'
        reference = 'local.region_for_analysis'
    if source == 'default':
        definitions = 'variable "analysis_region" { type = string\n default = "ap-northeast-2" }\n'
    else:
        files['limits.tfvars'] += '\nanalysis_region = "ap-northeast-2"\n'
    files['main.tf'] = files['main.tf'].replace(REGIONAL_PROVIDER, definitions + f'provider "aws" {{ region = {reference} }}')
    return files


@pytest.mark.parametrize('source', ['direct', 'local', 'default'])
def test_selected_declared_region_is_resolved_from_local_inputs(source):
    result = policy_result(region_policy_files(source), s3_query())
    assert 'project_context_issues' not in result
    assert result['evaluation']['document_pair_status'] == 'BOTH_DOCUMENTS_ALLOW_CANDIDATE'


def test_region_reuses_verified_aws_alias_mapping():
    files = eks_files()
    files['main.tf'] = files['main.tf'].replace(REGIONAL_PROVIDER, '''
variable "analysis_region" { type = string }
provider "aws" {
  alias = "site"
  region = var.analysis_region
}
''').replace('  source = "./platform"', '  source = "./platform"\n  providers = { aws = aws.site }')
    files['limits.tfvars'] = 'analysis_region = "ap-northeast-2"'
    result = policy_result(files, eks_query())
    assert result['evaluation']['policy_prediction'] == 'ALLOW_CANDIDATE', result


def test_conflicting_endpoint_region_blocks_pair_and_discovery():
    files = region_policy_files()
    files['other.tfvars'] = files['limits.tfvars'].replace('ap-northeast-2', 'us-east-1')
    allowed = policy_result(files, s3_query())
    body = upload(files, s3_query()) | {'tfvars': 'other.tfvars'}
    result = analyze_managed_service_upload(body, 'fixture')
    assert result['source_identity'] != allowed['source_identity']
    assert result['request_identity'] == allowed['request_identity']
    assert result['project_context_issues'] == ['S3_ENDPOINT_REGION_CONFLICT']
    assert result['evaluation']['document_pair_status'] == 'UNKNOWN'
    candidates = analyze_managed_service_upload(upload(files) | {'tfvars': 'other.tfvars'}, 'fixture')
    assert candidates['project_context_issues'] == result['project_context_issues']
    assert candidates['candidates']['S3_POLICY'] == []


@pytest.mark.parametrize('issue,code', [
    ('missing', 'AWS_PROVIDER_REGION_UNRESOLVED'), ('sensitive', 'AWS_PROVIDER_REGION_UNRESOLVED'),
    ('lookup', 'PROVIDER_DATA_EVIDENCE_REQUIRED'), ('alias', 'AWS_PROVIDER_SCOPE_UNCONFIRMED'),
    ('ambient', 'TFVARS_SELECTION_REQUIRED')])
def test_provider_context_reports_the_missing_evidence(issue, code):
    files = region_policy_files()
    if issue == 'missing':
        files['limits.tfvars'] = files['limits.tfvars'].replace('analysis_region = "ap-northeast-2"', '')
    elif issue == 'sensitive':
        files['main.tf'] = files['main.tf'].replace('variable "analysis_region" { type = string }',
                                                  'variable "analysis_region" { type = string\n sensitive = true }')
    elif issue == 'lookup':
        files['main.tf'] = files['main.tf'].replace('region = local.region_for_analysis', 'region = data.aws_region.n.name')
        files['main.tf'] += '\ndata "aws_region" "n" {}'
    elif issue == 'alias':
        files['main.tf'] += '\nprovider "aws" { alias = "other"\n region = "us-east-1" }'
    else:
        files['implicit.auto.tfvars'] = 'analysis_region = "us-east-1"'
    result = policy_result(files, s3_query())
    assert result['evaluation']['document_pair_status'] == 'UNKNOWN'
    assert result['evaluation']['layers'] == {} and code in result['project_context_issues']


def test_provider_normalization_preserves_original_declarations_and_ignores_environment(monkeypatch):
    monkeypatch.setenv('AWS_REGION', 'us-east-1')
    monkeypatch.setenv('TF_VAR_analysis_region', 'us-east-1')
    files = region_policy_files('direct')
    docs = [hcl2.loads(files['main.tf'])]
    original = deepcopy(docs)
    _, missing, unresolved = project_declared_aws_region(docs, None)
    assert missing is None and unresolved and docs == original
    projected, literal, unresolved = project_declared_aws_region(docs, hcl2.loads(files['limits.tfvars']))
    assert literal == 'ap-northeast-2' and unresolved is False
    assert docs == original and projected != original
