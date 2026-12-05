"""Offline selected planned IAM policy document evaluation, not effective IAM.

Raw Plan values are consumed transiently only. Existing S3 identity statement
semantics are reused, but an attachment or complete effective policy set is
never assumed. No raw policy or scenario values returned.
"""
import hashlib
import json

from backend.aws.s3_authorization_evidence import ASSERTIONS, analyze_s3_authorization
from backend.iac.plan_adapter import load_plan, _read, _mask_at

MAX_PLAN = 10 * 1024 * 1024
MAX_POLICY = 65536
MAX_REQUEST = 16384
POLICY_KINDS = {'aws_iam_policy', 'aws_iam_role_policy', 'aws_iam_user_policy', 'aws_iam_group_policy'}


def _bounded_json(raw, limit):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= limit:
        raise ValueError('Invalid or oversized JSON input')
    return _read(raw)


def _normalize(value):
    # Terraform IAM policy attributes are JSON strings, not HCL expressions.
    if not isinstance(value, str):
        return None
    try:
        encoded = value.encode('utf-8')
        doc = _bounded_json(encoded, MAX_POLICY)
        if doc.get('Version') != '2012-10-17' or not set(doc) <= {'Version', 'Id', 'Statement'}:
            return None
        statements = doc.get('Statement')
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list) or not 1 <= len(statements) <= 128:
            return None
        # Preserve unsupported statement elements: the existing evaluator must
        # mark them unresolved, not silently strip or rewrite them.
        return {**doc, 'Statement': statements}
    except (ValueError, RecursionError, UnicodeError):
        return None


def evaluate_planned_iam_policy(plan_raw, address, request_raw):
    """Evaluate one selected document against an asserted S3 read request.

    No automatic registration, ARN inference, attachment, boundary, trust,
    group, organization, endpoint, KMS or effective authorization conclusion.
    """
    if not isinstance(address, str) or not 1 <= len(address) <= 1000:
        raise ValueError('Invalid selected policy address')
    doc = _bounded_json(plan_raw, MAX_PLAN)
    request = _bounded_json(request_raw, MAX_REQUEST)
    # Validate request even when the selected policy cannot be read.
    def analyze(policies):
        wrapper = {'schema': 'cloudpath-s3-authz-v1', 'request': request,
                   'policies': {'identity': policies, 'bucket': [], 'endpoint': []},
                   'complete': {'identity': True, 'bucket': False, 'endpoint': False},
                   'assertions': {a: False for a in ASSERTIONS}}
        return analyze_s3_authorization(json.dumps(wrapper, ensure_ascii=True, allow_nan=False).encode())
    empty = analyze([])
    try:
        _, identity, snapshot = load_plan(plan_raw)
    except (ValueError, RecursionError, TypeError, KeyError, OverflowError) as exc:
        raise ValueError('Invalid selected Terraform Plan') from exc
    projection = snapshot['iac_common_model']['iam_declarations']
    selected = next((r for r in projection['resources'] if r['address'] == address), None)
    result = {'schema': 'cloudpath-iac-planned-iam-policy-evaluation-v1',
              'input_identity': identity, 'request_identity': 'sha256-asserted-request-v1:' + hashlib.sha256(request_raw).hexdigest(),
              'address': address, 'source': 'TERRAFORM_PLAN_JSON', 'layer': 'PLANNED',
              'scope': 'ONE_SELECTED_IDENTITY_POLICY_DOCUMENT_ONLY', 'request_basis': 'EXPLICIT_HYPOTHETICAL_ASSERTION',
              'document_status': 'UNAVAILABLE', 'document_match_status': 'UNKNOWN',
              'matching_allow_count': 0, 'matching_deny_count': 0, 'unresolved_statement_count': 0,
              'attachment_status': 'NOT_EVALUATED', 'permissions_boundary_status': 'NOT_EVALUATED',
              'inventory_registration': 'NOT_PERFORMED', 'authorization_status': 'UNKNOWN',
              'complete': False, 'live_observation': False}
    if selected is None or selected['kind'] not in POLICY_KINDS:
        result['document_status'] = 'UNSUPPORTED_OR_ABSENT_POLICY_ADDRESS'
        return result
    state = selected['field_status'].get('policy')
    if state != 'PLANNED_VALUE':
        # The adapter now quarantines contradictory row metadata. Preserve
        # the specific diagnostic without reading any masked policy value.
        if state == 'UNKNOWN_AFTER_APPLY':
            pending_metadata = [doc['planned_values']['root_module']]
            metadata_rows = []
            while pending_metadata:
                module = pending_metadata.pop()
                metadata_rows.extend(r for r in module.get('resources', []) if r.get('mode') == 'managed' and r.get('address') == address)
                pending_metadata.extend(module.get('child_modules', []))
            metadata_changes = [r for r in doc['resource_changes'] if r.get('mode') == 'managed' and not r.get('deposed') and r.get('address') == address]
            if len(metadata_rows) == len(metadata_changes) == 1 and any(k in metadata_changes[0] and metadata_changes[0][k] != metadata_rows[0].get(k) for k in ('type', 'name', 'provider_name')):
                result['document_status'] = 'CHANGE_METADATA_MISMATCH'
                return result
        result['document_status'] = state or 'UNRESOLVED_REFERENCE_OR_VALUE'
        return result
    if doc.get('complete') is not True or doc.get('deferred_changes') or doc.get('action_invocations'):
        result['document_status'] = 'PLAN_INCOMPLETE'
        return result
    if empty.get('reason') == 'CROSS_ACCOUNT_SCOPE_UNSUPPORTED':
        result['document_status'] = 'REQUEST_SCOPE_UNSUPPORTED'
        return result
    # Adapter has already validated module hierarchy and shared address grammar.
    # Require an unambiguous matching raw row and explicit masks for this field.
    pending = [doc['planned_values']['root_module']]
    rows = []
    while pending:
        module = pending.pop()
        rows.extend(r for r in module.get('resources', []) if r.get('mode') == 'managed' and r.get('address') == address)
        pending.extend(module.get('child_modules', []))
    changes = [r for r in doc['resource_changes'] if r.get('mode') == 'managed' and not r.get('deposed') and r.get('address') == address]
    if len(rows) != 1 or len(changes) != 1:
        result['document_status'] = 'UNRESOLVED_REFERENCE_OR_VALUE'
        return result
    row, change_row = rows[0], changes[0]
    change = change_row['change']
    # Cross-check type and provider when change-side metadata is present.
    if any(k in change_row and change_row[k] != row.get(k) for k in ('type', 'name', 'provider_name')):
        result['document_status'] = 'CHANGE_METADATA_MISMATCH'
        return result
    masks = [row.get('sensitive_values'), change.get('after_sensitive'), change.get('after_unknown')]
    if any(not isinstance(m, dict) for m in masks) or any(_mask_at(m, 'policy') is not False for m in masks):
        result['document_status'] = 'UNRESOLVED_REFERENCE_OR_VALUE'
        return result
    value = row.get('values', {}).get('policy')
    after = change.get('after')
    if not isinstance(after, dict) or 'policy' not in after or after['policy'] != value:
        result['document_status'] = 'CHANGE_VALUE_UNCONFIRMED'
        return result
    normalized = _normalize(value)
    if normalized is None:
        result['document_status'] = 'INVALID_OR_UNSUPPORTED_POLICY_DOCUMENT'
        return result
    evaluated = analyze([normalized])['layers']['identity']
    result.update(document_status='NORMALIZED',
                  document_match_status=evaluated['status'],
                  matching_allow_count=len(evaluated['matching_allows']),
                  matching_deny_count=len(evaluated['matching_denies']),
                  unresolved_statement_count=len(evaluated['unresolved_statements']))
    # Even an explicit deny of an unattached selected document cannot be
    # promoted to a verdict on the asserted principal's effective access.
    return result
