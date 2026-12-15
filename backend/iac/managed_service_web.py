"""Transient, explicit managed-service request/discovery for local web UI.

No inventory mutation, external reads or provider execution. Explicit HCL-only
hypothetical segment predictions are separate from overall connectivity.
Qualified HCL project ZIPs support service segments and selected EKS/S3 policy checks.
"""
import hashlib
import json

from backend.iac.iam_hcl_policy import _root_policy_sources
from backend.iac.iam_module_policy import _default_provider_scope
from backend.iac.local_modules import DATA_WARNING, DYNAMIC_WARNING, REGION_WARNING, S3_REGION_WARNING
from backend.iac.managed_service_request import read_request
from backend.iac.managed_services import project_hcl_services, hcl_scope_restricted
from backend.iac.plan_adapter import load_plan
from backend.iac.resource_address import resource_kind
from backend.iac.terraform_parser import resources_from_document
from backend.iac.upload_snapshot import load_project_snapshot, validate_files, MAX_RESOURCES
from backend.iac.iam_policy_evaluation import MAX_REQUEST

_KINDS = {'aws_lb_listener': 'ALB_RULE', 'aws_alb_listener': 'ALB_RULE',
          'aws_s3_bucket_policy': 'S3_POLICY', 'aws_vpc_endpoint': 'S3_POLICY'}
_OPERATION_MODES = {
    'DISCOVER': ('PLAN', 'HCL_ROOT', 'HCL_PROJECT'), 'EVALUATE': ('PLAN', 'HCL_ROOT', 'HCL_PROJECT'),
    'SEGMENT': ('HCL_ROOT', 'HCL_PROJECT'), 'EKS_WORKLOAD': ('HCL_ROOT', 'HCL_PROJECT'),
    'EKS_POLICY': ('HCL_ROOT', 'HCL_PROJECT'),
}
_PROJECT_ISSUES = {
    DYNAMIC_WARNING: 'DYNAMIC_BLOCK_UNRESOLVED',
    REGION_WARNING: 'AWS_PROVIDER_REGION_UNRESOLVED',
    DATA_WARNING: 'PROVIDER_DATA_EVIDENCE_REQUIRED',
    S3_REGION_WARNING: 'S3_ENDPOINT_REGION_CONFLICT',
    'Unmodeled local Module provider configuration': 'AWS_PROVIDER_SCOPE_UNCONFIRMED',
    'Unmodeled local Module provider requirements': 'AWS_PROVIDER_SCOPE_UNCONFIRMED',
    'Unselected automatically loaded Terraform variable files; session restricted': 'TFVARS_SELECTION_REQUIRED',
}


def _root_resources(items):
    documents, _ = _root_policy_sources([raw for _, raw in items])
    if any(type(d) is not dict for d in documents) or not _default_provider_scope(documents, root=True):
        raise ValueError('Unsupported root provider scope')
    if any(d.get(k) for d in documents for k in ('module', 'data', 'moved', 'removed', 'import', 'ephemeral', 'check', 'action')):
        raise ValueError('Unexpanded root context')
    resources = []
    for doc in documents:
        resources.extend(resources_from_document(doc))
        if len(resources) > MAX_RESOURCES:
            raise ValueError('Resource limit')
    if not resources or len({r.id for r in resources}) != len(resources):
        raise ValueError('Empty or duplicate root resources')
    if any(r.provider != 'aws' or not resource_kind(r.id) or hcl_scope_restricted(r.attributes) for r in resources):
        raise ValueError('Unsupported resource scope or expansion')
    return resources


def analyze_managed_service_upload(body, current_identity):
    common = {'input_identity', 'mode', 'operation', 'files'}
    if type(body) is not dict or body.get('input_identity') != current_identity:
        raise ValueError('Invalid request or stale context')
    op, mode = body.get('operation'), body.get('mode')
    required = common | ({'request_json'} if op != 'DISCOVER' else set())
    project = mode == 'HCL_PROJECT'
    if project:
        required.add('root')
    allowed = required | ({'tfvars'} if project else set())
    if (not isinstance(op, str) or mode not in _OPERATION_MODES.get(op, ())
            or not required <= body.keys() <= allowed):
        raise ValueError('Unsupported mode or request fields')
    req, req_raw = None, None
    if op != 'DISCOVER':
        text = body['request_json']
        if type(text) is not str or not 0 < len(text) <= MAX_REQUEST:
            raise ValueError('Invalid request JSON')
        req_raw = text.encode('utf-8')
        if op == 'SEGMENT':
            from backend.iac.managed_service_segment import read_segment
            req = read_segment(req_raw)
        elif op == 'EKS_WORKLOAD':
            from backend.iac.managed_service_eks import read_eks_request
            req = read_eks_request(req_raw)
        elif op == 'EKS_POLICY':
            from backend.iac.managed_service_eks_policy import read_eks_policy
            req, _, _ = read_eks_policy(req_raw)
        else:
            req = read_request(req_raw)
            if project and req['kind'] not in ('S3_POLICY', 'S3_POLICY_PAIR'):
                raise ValueError('Unsupported policy for module project')
            selected_kind = resource_kind(req['address'])
            if req['kind'] == 'S3_POLICY_PAIR':
                if selected_kind != 'aws_vpc_endpoint':
                    raise ValueError('Expected VPC Endpoint reference')
            elif _KINDS.get(selected_kind) != req['kind']:
                raise ValueError('Request address kind mismatch')
    closed = None
    if project:
        files = body['files']
        if type(files) is not list or len(files) != 1 or not isinstance(body['root'], str):
            raise ValueError('Select one project ZIP and a root path')
        resources, source_basis, snapshot = load_project_snapshot(
            files[0], root=body['root'], tfvars=body.get('tfvars'), resolve_s3_policy_inputs=op != 'SEGMENT')
        closed = (snapshot['hcl_resolution'].get('closed_local_modules') is True
                  and all(r.provider == 'aws' and not hcl_scope_restricted(r.attributes) for r in resources))
    else:
        items = validate_files(body['files'], allow_plan=mode == 'PLAN')
        source_basis = sorted((n, hashlib.sha256(raw).hexdigest()) for n, raw in items)
    if mode == 'PLAN':
        if len(items) != 1 or not items[0][0].endswith('.json'):
            raise ValueError('Select one Plan JSON')
        _, _, snapshot = load_plan(items[0][1], managed_request=req)
        projection = snapshot['iac_common_model'].get('managed_services', {'resources': []})
    else:
        if not project:
            resources = _root_resources(items)
        if op == 'SEGMENT':
            from backend.iac.managed_service_segment import evaluate_hcl_service_segment
            evaluation = evaluate_hcl_service_segment(resources, req_raw, closed_local_modules=closed)
        elif op == 'EKS_WORKLOAD':
            from backend.iac.managed_service_eks import evaluate_hcl_eks_workload
            evaluation = evaluate_hcl_eks_workload(resources, req_raw, closed_local_modules=closed)
        elif op == 'EKS_POLICY':
            from backend.iac.managed_service_eks_policy import evaluate_hcl_eks_policy
            evaluation = evaluate_hcl_eks_policy(resources, req_raw, closed_local_modules=closed)
        else:
            if op == 'DISCOVER' and closed is False:
                resources = []
            projection = project_hcl_services(resources, request=req, flattened_module_references=closed is True,
                                              context_complete=closed is not False)
    source_identity = 'sha256-managed-service-source-v1:' + hashlib.sha256(json.dumps(
        [mode, source_basis],
        ensure_ascii=True, separators=(',', ':')).encode('ascii')).hexdigest()
    result = {'schema': 'cloudpath-iac-managed-service-web-v1', 'mode': mode, 'operation': op,
              'source_identity': source_identity, 'layer': 'HYPOTHETICAL' if op in ('SEGMENT', 'EKS_WORKLOAD', 'EKS_POLICY') else 'PLANNED', 'complete': False,
              'authorization_status': 'UNKNOWN', 'connectivity_status': 'NOT_EVALUATED',
              'runtime_state': 'NOT_OBSERVED', 'inventory_registration': 'NOT_PERFORMED'}
    if project and closed is False:
        issues = {code for warning, code in _PROJECT_ISSUES.items() if warning in snapshot['warnings']}
        result['project_context_issues'] = sorted(issues or {'LOCAL_MODULE_CONTEXT_UNCONFIRMED'})
    if op == 'DISCOVER':
        result['candidates'] = {k: sorted({r['address'] for r in projection['resources']
            if resource_kind(r['address']) == r['kind'] and _KINDS.get(r['kind']) == k
            and (not project or k == 'S3_POLICY')})
            for k in ('ALB_RULE', 'S3_POLICY')}
    else:
        result['request_identity'] = 'sha256-managed-service-request-v1:' + hashlib.sha256(req_raw).hexdigest()
        result['evaluation'] = evaluation if op in ('SEGMENT', 'EKS_WORKLOAD', 'EKS_POLICY') else projection['request_evaluation']
    return result
