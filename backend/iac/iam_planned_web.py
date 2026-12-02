"""Local, transient Plan IAM evaluation API. No inventory mutation or AWS calls."""
from backend.iac.iam_policy_composition import compose_planned_iam_policies
from backend.iac.iam_coverage_summary import summarize_iam_coverage
from backend.iac.iam_policy_evaluation import MAX_REQUEST
from backend.iac.upload_snapshot import validate_files

_FIELDS = {'input_identity', 'plan_file', 'principal_address', 'selections', 'request_json'}


def analyze_planned_iam_upload(body, current_identity):
    """Process only explicitly supplied Plan bytes and an asserted request.

    The current identity is a stale-session guard, not the Plan's provenance.
    The separate result identity is calculated by the existing Plan engine.
    Never accept a client-supplied evaluation or coverage summary.
    """
    if type(body) is not dict or set(body) != _FIELDS or body['input_identity'] != current_identity:
        raise ValueError('Invalid planned IAM request or stale context')
    [(name, plan_raw)] = validate_files([body['plan_file']], allow_plan=True)
    if not name.endswith('.json'):
        raise ValueError('Select one Plan JSON file')
    request = body['request_json']
    if type(request) is not str or not 0 < len(request) <= MAX_REQUEST:
        raise ValueError('Invalid request JSON')
    request_raw = request.encode('utf-8')
    if len(request_raw) > MAX_REQUEST:
        raise ValueError('Invalid request JSON size')
    result = compose_planned_iam_policies(plan_raw, body['principal_address'], body['selections'], request_raw, check_selection_coverage=True)
    coverage = summarize_iam_coverage(result)
    # Only engine-derived, bounded status/count data and input identities.
    # No raw Plan, request values, filenames, addresses or policy documents.
    return {'schema': 'cloudpath-iac-planned-iam-web-v1',
            'plan_identity': result['input_identity'], 'request_identity': result['request_identity'],
            'source': 'TERRAFORM_PLAN_JSON', 'layer': 'PLANNED',
            'scope': result['scope'], 'request_basis': 'EXPLICIT_HYPOTHETICAL_ASSERTION',
            'principal_status': result['principal_status'], 'provider_scope': result['provider_scope'],
            'selected_identity_status': result['selected_identity_status'],
            'selected_grant_status': result['selected_grant_status'],
            'boundary_status': result['boundary_status'],
            'identity_documents': result['identity_documents'],
            'coverage': coverage,
            'authorization_status': 'UNKNOWN', 'complete': False,
            'live_observation': False, 'inventory_registration': 'NOT_PERFORMED'}
