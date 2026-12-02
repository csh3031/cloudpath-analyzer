"""Bounded declaration address suggestions; no policy values or authorization evaluation."""
from pathlib import PurePosixPath
from backend.iac.upload_snapshot import (validate_files, read_project_zip, select_project_root,
    load_project_snapshot, _load_items, MAX_RESOURCES)
from backend.iac.plan_adapter import load_plan
from backend.iac.resource_address import resource_kind

KINDS = {'principals': {'aws_iam_role', 'aws_iam_user'},
         'policies': {'aws_iam_policy', 'aws_iam_role_policy', 'aws_iam_user_policy'},
         'attachments': {'aws_iam_role_policy_attachment', 'aws_iam_user_policy_attachment'}}
ZIP_MODES = {'LOCAL_MODULE', 'CROSS_MODULE', 'ROOT_CHILD_OUTPUT', 'CHILD_POLICY_INPUT'}


def discover_iam_addresses(body, current_identity):
    if type(body) is not dict or type(body.get('mode')) is not str or body.get('input_identity') != current_identity:
        raise ValueError('Invalid discovery or stale context')
    mode = body['mode']
    common = {'mode', 'input_identity'}
    if mode == 'PLAN' and set(body) == common | {'plan_file'}:
        [(name, raw)] = validate_files([body['plan_file']], allow_plan=True)
        if not name.endswith('.json'):
            raise ValueError('Expected Plan JSON')
        resources, _, snapshot = load_plan(raw, name, MAX_RESOURCES)
    elif mode == 'HCL_ROOT' and set(body) == common | {'files'}:
        resources, _, snapshot = _load_items(validate_files(body['files'], allow_tfvars=True))
    elif mode in ZIP_MODES | {'HCL_ZIP_ROOT'}:
        expected = common | {'project_file', 'root'} | ({'tfvars'} if mode == 'HCL_ZIP_ROOT' else set())
        if set(body) != expected or type(body['root']) is not str or not 0 < len(body['root']) <= 240:
            raise ValueError('Explicit project root required')
        if mode == 'HCL_ZIP_ROOT':
            sources, _ = read_project_zip(body['project_file'])
            selected = body['tfvars']
            root, _, items = select_project_root(sources, body['root'], selected)
            if any(str(PurePosixPath(k).parent) == root and
                   (PurePosixPath(k).name == 'terraform.tfvars' or k.endswith('.auto.tfvars'))
                   and k != selected for k in sources):
                raise ValueError('Unselected automatic tfvars')
            resources, _, snapshot = _load_items(items, allow_module_only=True)
        else:
            resources, _, snapshot = load_project_snapshot(body['project_file'], root=body['root'])
    else:
        raise ValueError('Invalid discovery mode or fields')
    # Use existing value-free declaration projection, never native IDs, attributes,
    # policy text or inferred links. Addresses are user-supplied declaration labels.
    rows = snapshot.get('iac_common_model', {}).get('iam_declarations', {}).get('resources', [])
    if len(rows) > MAX_RESOURCES:
        raise ValueError('Discovery resource limit')
    result = {key: [] for key in KINDS}
    for row in rows:
        address, kind = row['address'], row['kind']
        if len(address) > 1000 or resource_kind(address) != kind:
            continue
        if mode in {'PLAN', 'HCL_ROOT', 'HCL_ZIP_ROOT'} and address.startswith('module.'):
            continue
        for key, kinds in KINDS.items():
            if kind in kinds:
                result[key].append(address)
    return {'schema': 'cloudpath-iac-iam-address-candidates-v1', 'mode': mode,
            'layer': 'PLANNED', 'authorization_status': 'NOT_EVALUATED', 'complete': False,
            'inventory_registration': 'NOT_PERFORMED', 'candidates': {k: sorted(set(v)) for k,v in result.items()}}
