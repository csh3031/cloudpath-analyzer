"""Verify module ZIP policy checks through the normal managed-service API."""
from base64 import b64encode
from copy import deepcopy
import json

import pytest

from backend.iac.managed_service_eks import evaluate_hcl_eks_workload
from backend.iac.managed_service_web import analyze_managed_service_upload
from backend.iac.upload_snapshot import load_project_snapshot, package_project_folder


EKS_CLUSTER = 'module.platform["blue"].module.cluster.aws_eks_cluster.example'
S3_BUCKET_POLICY = 'module.artifact_policy.aws_s3_bucket_policy.main'
S3_ENDPOINT = 'module.network["private"].aws_vpc_endpoint.s3'


def eks_files():
    return {
        'main.tf': '''
provider "aws" { region = "ap-northeast-2" }
module "platform" {
  source = "./platform"
  for_each = { blue = true, green = false }
  private = each.value
  name = each.key
}
''',
        'platform/main.tf': '''
variable "private" { type = bool }
variable "name" { type = string }
module "cluster" {
  source = "./cluster"
  private = var.private
  name = var.name
}
''',
        'platform/cluster/main.tf': '''
variable "private" { type = bool }
variable "name" { type = string }
variable "version" {
  type = string
  default = "1.31"
}
resource "aws_iam_role" "cluster" { assume_role_policy = "{}" }
resource "aws_eks_cluster" "example" {
  name = var.name
  version = var.version
  role_arn = aws_iam_role.cluster.arn
  vpc_config { endpoint_private_access = var.private }
}
''',
    }


def pod(name, ns):
    return {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': name, 'namespace': ns, 'labels': {'app': name}},
            'spec': {'containers': [{'name': 'web', 'image': 'private-image',
                                     'ports': [{'name': 'tcp-web', 'containerPort': 8080}]}]}}


def eks_query(kind='EKS_POLICY'):
    service = {'apiVersion': 'v1', 'kind': 'Service', 'metadata': {'name': 'private-service', 'namespace': 'server'},
               'spec': {'selector': {'app': 'private-server'}, 'ports': [{'port': 80, 'targetPort': 'tcp-web'}]}}
    target = pod('private-server', 'server')
    if kind == 'EKS_WORKLOAD':
        return {'kind': kind, 'address': EKS_CLUSTER, 'assume_cluster_association': True,
                'service': service, 'workloads': [target], 'service_port': 80}
    return {'kind': kind, 'address': EKS_CLUSTER, 'source': pod('private-client', 'client'), 'destination': target,
            'destination_port': 8080, 'networkPolicies': [], 'service_binding': {'service': service, 'service_port': 80},
            'assumptions': dict.fromkeys(('cluster_association', 'complete_policy_set',
                                        'complete_namespace_and_pod_labels', 'direct_pod_tcp'), True),
            'namespaces': [{'name': ns, 'labels': {'kubernetes.io/metadata.name': ns}} for ns in ('client', 'server')]}


def s3_files():
    declarations = '''
variable "effect" { type = string }
variable "objects" { type = string }
'''
    document = '''jsonencode({
    Version = "2012-10-17"
    Statement = [{Effect = var.effect, Principal = "*", Action = "s3:GetObject", Resource = var.objects}]
  })'''
    return {
        'main.tf': '''
provider "aws" { region = "ap-northeast-2" }
variable "bucket_name" { type = string }
variable "endpoint_effect" { type = string }
variable "objects" { type = string }
module "storage" {
  source = "./storage"
  name = var.bucket_name
}
module "artifact_policy" {
  source = "./policy"
  bucket = module.storage.name
  effect = "Allow"
  objects = var.objects
}
module "network" {
  source = "./network"
  for_each = { private = "com.amazonaws.ap-northeast-2.s3" }
  service = each.value
  effect = var.endpoint_effect
  objects = var.objects
}
''',
        'limits.tfvars': '''
bucket_name = "cloudpath-fixture-artifacts"
objects = "arn:aws:s3:::cloudpath-fixture-artifacts/*"
endpoint_effect = "Allow"
''',
        'storage/main.tf': '''
variable "name" { type = string }
resource "aws_s3_bucket" "artifacts" { bucket = var.name }
output "name" { value = aws_s3_bucket.artifacts.bucket }
''',
        'policy/main.tf': declarations + '''
variable "bucket" { type = string }
resource "aws_s3_bucket_policy" "main" {
  bucket = var.bucket
  policy = ''' + document + '\n}\n',
        'network/main.tf': declarations + '''
variable "service" { type = string }
resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }
resource "aws_vpc_endpoint" "s3" {
  vpc_id = aws_vpc.main.id
  service_name = var.service
  vpc_endpoint_type = "Gateway"
  policy = ''' + document + '\n}\n',
    }


def s3_query(kind='S3_POLICY_PAIR'):
    request = {'principal_arn': 'arn:aws:iam::123456789012:role/fixture-reader', 'bucket_account': '123456789012',
               'action': 's3:GetObject', 'resource': 'arn:aws:s3:::cloudpath-fixture-artifacts/demo.json',
               'endpoint_id': 'vpce-22222222', 'endpoint_type': 'Gateway', 'vpc_id': 'vpc-12345678',
               'secure_transport': True}
    query = {'kind': kind, 'address': S3_ENDPOINT if kind == 'S3_POLICY_PAIR' else S3_BUCKET_POLICY, 'request': request}
    if kind == 'S3_POLICY_PAIR':
        query['bucket_policy'] = S3_BUCKET_POLICY
    return query


def upload(files, request=None):
    archive = package_project_folder([{'name': path, 'content_base64': b64encode(source.encode()).decode()}
                                      for path, source in files.items()])
    op = 'DISCOVER' if request is None else 'EVALUATE' if request['kind'].startswith('S3_') else request['kind']
    body = {'input_identity': 'fixture', 'mode': 'HCL_PROJECT', 'operation': op, 'files': archive, 'root': '.'}
    if 'limits.tfvars' in files:
        body['tfvars'] = 'limits.tfvars'
    if request is not None:
        body['request_json'] = json.dumps(request)
    return body


def run(files, query):
    body = upload(files, query)
    original = deepcopy(body)
    result = analyze_managed_service_upload(body, 'fixture')
    assert body == original and result['complete'] is False
    evaluation = result['evaluation']
    for key, value in (('authorization_status', 'UNKNOWN'), ('connectivity_status', 'NOT_EVALUATED'),
                       ('runtime_state', 'NOT_OBSERVED'), ('inventory_registration', 'NOT_PERFORMED')):
        assert evaluation[key] == result[key] == value
    assert all(value not in repr(result) for value in ('private-client', 'private-server', 'private-image',
                'cloudpath-fixture-artifacts', 'fixture-reader', 'vpce-22222222', 'Statement', 'limits.tfvars'))
    return evaluation


@pytest.mark.parametrize('kind', ('EKS_WORKLOAD', 'EKS_POLICY'))
@pytest.mark.parametrize('slot', ('blue', 'green'))
def test_eks_nested_repeated_cluster_resolves_exact_address(kind, slot):
    q = eks_query(kind)
    q['address'] = EKS_CLUSTER.replace('blue', slot)
    result = run(eks_files(), q)
    assert result['address'] == q['address']
    if kind == 'EKS_WORKLOAD':
        assert result['candidates'] == [{'workload_index': 0, 'kind': 'Pod', 'target_port': 8080}]
    else:
        assert result['policy_prediction'] == 'ALLOW_CANDIDATE' and result['enforcement'] == 'NOT_OBSERVED'
        assert result['service_binding']['target_port'] == 8080
        assert result['service_binding']['translation_status'] == 'NOT_EVALUATED'


@pytest.mark.parametrize('direction,namespace', [('Egress', 'client'), ('Ingress', 'server')])
def test_eks_policy_denies_only_the_matching_direction(direction, namespace):
    q = eks_query()
    q['networkPolicies'] = [{'kind': 'NetworkPolicy', 'apiVersion': 'networking.k8s.io/v1',
                             'metadata': {'name': 'private-policy', 'namespace': namespace},
                             'spec': {'podSelector': {}, 'policyTypes': [direction], direction.lower(): []}}]
    result = run(eks_files(), q)
    assert result['policy_prediction'] == 'BLOCKED'
    assert {row['direction']: row['status'] for row in result['directions']} == {
        direction: 'BLOCKED', ('Ingress' if direction == 'Egress' else 'Egress'): 'ALLOW_CANDIDATE'}


@pytest.mark.parametrize('issue', ['missing_slot', 'provider', 'foreign_resource', 'dynamic_block',
                                  'unknown_repetition', 'incomplete_assumption', 'ambient_tfvars'])
def test_eks_unproven_context_never_grants(issue):
    files, q = eks_files(), eks_query()
    if issue == 'missing_slot':
        q['address'] = EKS_CLUSTER.replace('blue', 'invalid')
    elif issue == 'provider':
        files['platform/cluster/provider.tf'] = 'provider "aws" { region = "us-east-1" }'
    elif issue == 'foreign_resource':
        files['platform/cluster/extra.tf'] = 'resource "kubernetes_network_policy" "unknown" {}'
    elif issue == 'dynamic_block':
        files['platform/cluster/main.tf'] = files['platform/cluster/main.tf'].replace(
            'vpc_config { endpoint_private_access = var.private }',
            'dynamic "vpc_config" {\n for_each = var.unknown\n content { endpoint_private_access = var.private }\n}')
    elif issue == 'unknown_repetition':
        files['main.tf'] = files['main.tf'].replace('{ blue = true, green = false }', 'var.unassigned_modules')
    elif issue == 'ambient_tfvars':
        files['ambient.auto.tfvars'] = 'ignored = true'
    else:
        q['assumptions']['complete_policy_set'] = False
    result = run(files, q)
    assert result['policy_prediction'] == 'UNKNOWN' and result['directions'] == []
    if issue in ('provider', 'foreign_resource', 'dynamic_block', 'unknown_repetition', 'ambient_tfvars'):
        assert result['reason'] == 'LOCAL_MODULE_CONTEXT_UNCONFIRMED'


def test_eks_module_address_is_unavailable_to_the_direct_root_evaluator():
    files, q = eks_files(), eks_query('EKS_WORKLOAD')
    body = upload(files, q)
    resources, _, _ = load_project_snapshot(body['files'][0], root='.')
    result = evaluate_hcl_eks_workload(resources, body['request_json'].encode())
    assert result['reason'] == 'EKS_CLUSTER_DECLARATION_UNAVAILABLE'


@pytest.mark.parametrize('effect,outcome', [('Allow', 'BOTH_DOCUMENTS_ALLOW_CANDIDATE'), ('Deny', 'EXPLICIT_DENY')])
def test_s3_pair_resolves_scoped_policy_jsonencode_variables(effect, outcome):
    files, q = s3_files(), s3_query()
    files['limits.tfvars'] = files['limits.tfvars'].replace('endpoint_effect = "Allow"', f'endpoint_effect = "{effect}"')
    result = run(files, q)
    assert result['pair_context'] == 'MATCHED_HCL_DECLARATIONS_ASSERTED_IDS', result
    assert result['document_pair_status'] == outcome
    assert result['layers']['bucket']['status'] == 'ALLOW_CANDIDATE'
    assert result['layers']['endpoint']['status'] == ('ALLOW_CANDIDATE' if effect == 'Allow' else 'EXPLICIT_DENY')


@pytest.mark.parametrize('address', [S3_ENDPOINT, S3_BUCKET_POLICY])
def test_s3_single_document_remains_independent(address):
    q = s3_query('S3_POLICY')
    q['address'] = address
    result = run(s3_files(), q)
    assert result['document_match_status'] == 'ALLOW_CANDIDATE' and result['attachment_status'] == 'NOT_EVALUATED'


def test_s3_discovery_uses_selected_project_scope_and_returns_only_policy_addresses():
    files = s3_files()
    body = upload(files)
    outcome = analyze_managed_service_upload(body, 'fixture')
    assert outcome['candidates'] == {'ALB_RULE': [], 'S3_POLICY': [S3_BUCKET_POLICY, S3_ENDPOINT]}
    files['empty.auto.tfvars'] = 'objects = null'
    outcome = analyze_managed_service_upload(upload(files), 'fixture')
    assert outcome['candidates']['S3_POLICY'] == []


@pytest.mark.parametrize('defect', ['unsupported', 'sensitive', 'forged', 'provider', 'wrong_endpoint_type'])
def test_s3_unsupported_policy_and_scope_remain_unknown(defect):
    files, q = s3_files(), s3_query()
    if defect == 'unsupported':
        files['network/main.tf'] = files['network/main.tf'].split('  policy =')[0] + '  policy = local.unknown\n}'
    elif defect == 'sensitive':
        files['main.tf'] = files['main.tf'].replace('variable "objects" { type = string }',
                                                   'variable "objects" { type = string\n sensitive = true }')
    elif defect == 'forged':
        files['policy/main.tf'] = files['policy/main.tf'].replace('bucket = var.bucket',
                                                                 'bucket = module.storage.aws_s3_bucket.artifacts.bucket')
    elif defect == 'provider':
        files['network/provider.tf'] = 'provider "aws" { region = "us-east-1" }'
    else:
        q['request']['endpoint_type'] = 'Interface'
    result = run(files, q)
    assert result['document_pair_status'] == 'UNKNOWN'
    if defect in ('sensitive', 'forged', 'provider'):
        assert result['reason'] == 'INPUT_CONTEXT_INCOMPLETE' and result['layers'] == {}
    else:
        assert result['layers']['endpoint']['status'] == 'UNKNOWN'
        assert result['layers']['bucket']['status'] == 'ALLOW_CANDIDATE'


@pytest.mark.parametrize('defect,reason', [('bucket', 'DUPLICATE_BUCKET_DECLARATION'),
                                           ('policy', 'DUPLICATE_BUCKET_POLICY_ATTACHMENT')])
def test_s3_duplicate_concrete_bucket_name_cannot_qualify(defect, reason):
    files = s3_files()
    if defect == 'bucket':
        files['main.tf'] += '''
module "other" {
  source = "./storage"
  name = var.bucket_name
}
'''
    else:
        files['main.tf'] += '''
resource "aws_s3_bucket_policy" "literal" {
  bucket = "cloudpath-fixture-artifacts"
  policy = jsonencode({Version = "2012-10-17", Statement = []})
}
'''
    result = run(files, s3_query())
    assert result['document_pair_status'] == 'UNKNOWN' and result['layers']['bucket']['reason'] == reason
    assert result['layers']['endpoint']['status'] == 'ALLOW_CANDIDATE'


def test_s3_known_deny_preserved_when_peer_document_cannot_be_read():
    files = s3_files()
    files['network/main.tf'] = files['network/main.tf'].split('  policy =')[0] + '  policy = var.unresolved\n}'
    files['main.tf'] = files['main.tf'].replace('effect = "Allow"', 'effect = "Deny"')
    result = run(files, s3_query())
    assert result['pair_context'] == 'MATCHED_HCL_DECLARATIONS_ASSERTED_IDS'
    assert result['document_pair_status'] == 'EXPLICIT_DENY' and result['layers']['endpoint']['status'] == 'UNKNOWN'


def test_s3_policy_inputs_are_resolved_only_for_the_explicit_web_request():
    files, q = s3_files(), s3_query()
    body = upload(files, q)
    original = analyze_managed_service_upload(body, 'fixture')
    _, _, topology = load_project_snapshot(body['files'][0], root='.', tfvars='limits.tfvars')
    assert topology['hcl_resolution']['closed_local_modules'] is False
    files['limits.tfvars'] = files['limits.tfvars'].replace('endpoint_effect = "Allow"', 'endpoint_effect = "Deny"')
    changed = analyze_managed_service_upload(upload(files, q), 'fixture')
    assert changed['source_identity'] != original['source_identity']
    assert changed['request_identity'] == original['request_identity']
    with pytest.raises(ValueError):
        analyze_managed_service_upload(body, 'stale')
    with pytest.raises(ValueError):
        analyze_managed_service_upload(body | {'resolve_s3_policy_inputs': True}, 'fixture')


def test_eks_and_s3_checks_share_a_project_without_combining_verdicts():
    eks = eks_files()
    files = s3_files()
    platform_call = eks.pop('main.tf').split('module "platform"', 1)[1]
    files['main.tf'] += '\nmodule "platform"' + platform_call
    files.update(eks)
    files['limits.tfvars'] = files['limits.tfvars'].replace('endpoint_effect = "Allow"', 'endpoint_effect = "Deny"')
    assert run(files, s3_query())['document_pair_status'] == 'EXPLICIT_DENY'
    assert run(files, eks_query())['policy_prediction'] == 'ALLOW_CANDIDATE'
