"""Explicit local HCL IAM API, using existing bounded evaluators only."""
import hashlib
import json
from backend.iac.iam_hcl_policy import compose_hcl_iam_policy_files
from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from backend.iac.iam_cross_module_policy import (compose_multilevel_iam_policy_zip,
    compose_root_child_iam_policy_zip, compose_child_input_iam_policy_zip)
from backend.iac.iam_coverage_summary import summarize_iam_coverage
from backend.iac.iam_policy_evaluation import MAX_REQUEST
from backend.iac.upload_snapshot import validate_files, read_project_zip, select_project_root
from pathlib import PurePosixPath

_COMMON = {'input_identity', 'mode', 'principal_address', 'selections', 'request_json'}
_MODES = {'HCL_ROOT': {'files'}, 'LOCAL_MODULE': {'project_file', 'root'},
          'CROSS_MODULE': {'project_file', 'root'},
          'ROOT_CHILD_OUTPUT': {'project_file', 'root'},
          'CHILD_POLICY_INPUT': {'project_file', 'root'},
          'HCL_ZIP_ROOT': {'project_file', 'root', 'tfvars'}}


def analyze_hcl_iam_upload(body, current_identity):
    """Analyze only submitted sources. No filesystem discovery, registration or AWS calls."""
    if type(body) is not dict or type(body.get('mode')) is not str or body['mode'] not in _MODES:
        raise ValueError('Invalid HCL IAM mode')
    mode = body['mode']
    if set(body) != _COMMON | _MODES[mode] or body['input_identity'] != current_identity:
        raise ValueError('Invalid HCL IAM request or stale context')
    request = body['request_json']
    if type(request) is not str or not 0 < len(request) <= MAX_REQUEST:
        raise ValueError('Invalid request JSON')
    raw = request.encode('utf-8')
    if len(raw) > MAX_REQUEST:
        raise ValueError('Invalid request JSON size')
    principal, selections = body['principal_address'], body['selections']
    if type(principal) is not str or not 0 < len(principal) <= 1000:
        raise ValueError('Invalid principal address')
    if type(selections) is not list or not 1 <= len(selections) <= 8:
        raise ValueError('Invalid selection')
    for row in selections:
        if type(row) is not dict or set(row) != {'policy', 'attachment'}:
            raise ValueError('Invalid selection')
        for key, value in row.items():
            if key == 'attachment' and value is None:
                continue
            if type(value) is not str or not 0 < len(value) <= 1000:
                raise ValueError('Invalid selection address')
    if mode == 'HCL_ROOT':
        items = validate_files(body['files'], allow_tfvars=True)
        tfvars = next((v for n, v in items if n.endswith('.tfvars')), None)
        result = compose_hcl_iam_policy_files([v for n,v in items if n.endswith('.tf')], principal, selections, raw,
                                               tfvars_raw=tfvars, check_selection_coverage=True)
    else:
        root = body['root']
        if type(root) is not str or not 0 < len(root) <= 240:
            raise ValueError('Explicit project root required')
        if mode == 'HCL_ZIP_ROOT':
            sources, _ = read_project_zip(body['project_file'])
            selected = body['tfvars']
            root, _, items = select_project_root(sources, root, selected)
            # Never silently ignore Terraform's implicit variable file precedence.
            if any(str(PurePosixPath(k).parent) == root and
                   (PurePosixPath(k).name == 'terraform.tfvars' or k.endswith('.auto.tfvars'))
                   and k != selected for k in sources):
                raise ValueError('Unselected automatic tfvars in root')
            tfvars = next((v for n, v in items if n.endswith('.tfvars')), None)
            result = compose_hcl_iam_policy_files([v for n, v in items if n.endswith('.tf')],
                principal, selections, raw, tfvars_raw=tfvars, check_selection_coverage=True)
            # Bind the entire accepted project and explicit selection without emitting paths.
            binding = [root, selected, result['input_identity'],
                       [(k, hashlib.sha256(v).hexdigest()) for k, v in sorted(sources.items())]]
            result['input_identity'] = 'sha256-hcl-iam-zip-root-v1:' + hashlib.sha256(
                json.dumps(binding, ensure_ascii=True, separators=(',', ':')).encode('ascii')).hexdigest()
        elif mode == 'LOCAL_MODULE':
            result = compose_local_module_iam_policy_zip(body['project_file'], principal, selections, raw,
                root=root, explicit_module_inputs=True, explicit_child_aliases=True,
                explicit_repeated_modules=True, explicit_repeated_iam=True, explicit_iteration_policies=True,
                check_selection_coverage=True, check_repeated_selection_coverage=True)
        else:
            if len(selections) != 1 or selections[0]['attachment'] is None:
                raise ValueError('Select one cross-Module managed policy attachment')
            selection = selections[0]
            if mode in ('ROOT_CHILD_OUTPUT', 'CHILD_POLICY_INPUT'):
                evaluator = (compose_root_child_iam_policy_zip if mode == 'ROOT_CHILD_OUTPUT'
                             else compose_child_input_iam_policy_zip)
                result = evaluator(body['project_file'], principal, selection['attachment'],
                                   selection['policy'], raw, root=root)
            else:
                result = compose_multilevel_iam_policy_zip(body['project_file'], principal, selection['attachment'],
                    selection['policy'], raw, root=root, explicit_repeated_modules=True, explicit_provider_aliases=True,
                    explicit_repeated_iam=True, explicit_iteration_forwarding=True, check_selection_coverage=True,
                    check_project_selection_coverage=True, check_project_grant_links=True,
                    check_project_grant_scope=True, check_project_grant_instances=True)
    coverage = summarize_iam_coverage(result)
    # A selection fingerprint binds the explicitly selected declaration addresses, not a live principal.
    selection_identity = 'sha256-iac-iam-web-selection-v1:' + hashlib.sha256(json.dumps(
        [mode, principal, selections], sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode('ascii')).hexdigest()
    return {'schema': 'cloudpath-iac-hcl-iam-web-v1', 'mode': mode,
            'source': 'TERRAFORM_HCL', 'layer': 'PLANNED', 'source_identity': result['input_identity'],
            'selection_identity': selection_identity, 'request_identity': result['request_identity'],
            'scope': result['scope'], 'request_basis': 'EXPLICIT_HYPOTHETICAL_ASSERTION',
            'principal_status': result.get('principal_status', 'UNBOUND'),
            'module_status': result.get('module_status', 'NOT_APPLICABLE'),
            'provider_scope': result['provider_scope'], 'selected_identity_status': result['selected_identity_status'],
            'selected_grant_status': result['selected_grant_status'], 'boundary_status': result['boundary_status'],
            'identity_documents': result['identity_documents'], 'coverage': coverage,
            'authorization_status': 'UNKNOWN', 'complete': False, 'live_observation': False,
            'inventory_registration': 'NOT_PERFORMED'}
