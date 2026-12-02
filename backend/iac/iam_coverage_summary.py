"""Read-only presentation contract for existing planned IAM coverage results.

Not an evaluator, evidence verifier, or authorization decision. Accept only
internal composition result shapes; unrecognized or invalid sections stay
UNKNOWN. Never combine counts with different units or echo source values.
"""

_SCHEMAS = {
    'cloudpath-iac-planned-iam-composition-v1': ('TERRAFORM_PLAN_JSON', 'PLAN_ROOT'),
    'cloudpath-iac-hcl-iam-composition-v1': ('TERRAFORM_HCL', 'HCL_ROOT'),
    'cloudpath-iac-hcl-module-iam-composition-v1': ('TERRAFORM_HCL', 'LOCAL_MODULE'),
    'cloudpath-iac-hcl-multilevel-iam-v1': ('TERRAFORM_HCL', 'CROSS_MODULE'),
    'cloudpath-iac-hcl-root-child-iam-v1': ('TERRAFORM_HCL', 'ROOT_CHILD_OUTPUT'),
    'cloudpath-iac-hcl-child-input-iam-v1': ('TERRAFORM_HCL', 'CHILD_POLICY_INPUT'),
}
_DIRECT = {
    'ROOT_CHILD_OUTPUT': {},
    'CHILD_POLICY_INPUT': {},
    'PLAN_ROOT': {'SUBMITTED_PLAN_ROOT_STANDALONE_DIRECT_POLICIES_ONLY': 'DIRECT_POLICY_SELECTION_PAIR'},
    'HCL_ROOT': {'SUBMITTED_HCL_ROOT_STANDALONE_DIRECT_POLICIES_ONLY': 'DIRECT_POLICY_SELECTION_PAIR'},
    'LOCAL_MODULE': {
        'SUBMITTED_SELECTED_LOCAL_MODULE_STANDALONE_DIRECT_POLICIES_ONLY': 'DIRECT_POLICY_SELECTION_PAIR',
        'SUBMITTED_SELECTED_LOCAL_MODULE_DIRECT_INSTANCE_CANDIDATES_ONLY': 'DIRECT_POLICY_INSTANCE_SELECTION_PAIR',
    },
    'CROSS_MODULE': {'SUBMITTED_CROSS_MODULE_SELECTED_CONSUMER_DIRECT_GRANT_DECLARATIONS_ONLY': 'DIRECT_GRANT_DECLARATION_INSTANCE'},
}
_SCREEN = {'SUBMITTED_REACHABLE_LOCAL_MODULE_IAM_DECLARATION_SCREENING_ONLY': 'IAM_RESOURCE_DECLARATION_PER_MODULE_INSTANCE'}
_LINKS = {
    'SUBMITTED_FIXED_LOCAL_OUTSIDE_CONSUMER_DIRECT_TARGET_LINKS_ONLY': 'DIRECT_GRANT_DECLARATION_TEMPLATE',
    'SUBMITTED_SCOPED_LOCAL_OUTSIDE_CONSUMER_DIRECT_TARGET_LINKS_ONLY': 'DIRECT_GRANT_DECLARATION_TEMPLATE_PER_MODULE_INSTANCE',
    'SUBMITTED_SCOPED_LOCAL_OUTSIDE_CONSUMER_DIRECT_TARGET_INSTANCES_ONLY': 'DIRECT_GRANT_DECLARATION_INSTANCE',
}
_ALL = 'ALL_SUBMITTED_STANDALONE_DIRECT_CANDIDATES_SELECTED'
_OMITTED = 'OMITTED_DIRECT_CANDIDATES'


def _count(value):
    return value is None or (type(value) is int and 0 <= value <= 1000000)


def _section(raw, scopes, fields, *, direct=False):
    unknown = {'state': 'INVALID_OR_UNSUPPORTED', 'scope': None, 'count_unit': None,
               'status': 'UNKNOWN', 'counts': {key: None for key in fields}}
    if raw is None:
        return dict(unknown, state='NOT_REQUESTED')
    if type(raw) is not dict:
        return unknown
    scope, status = raw.get('scope'), raw.get('status')
    if type(scope) is not str or scope not in scopes or type(status) is not str:
        return unknown
    if raw.get('effective_policy_set_complete') is not False:
        return unknown
    unit = scopes[scope]
    if 'count_unit' in raw and raw['count_unit'] != unit:
        return unknown
    if status not in (('UNKNOWN', _ALL, _OMITTED) if direct else ('UNKNOWN',)):
        return unknown
    # Expansion-template count is a different unit and is absent in older modes.
    optional = {'unresolved_expansion_template_count'}
    if any(key not in raw for key in fields if key not in optional):
        return unknown
    counts = {key: raw.get(key) for key in fields}
    if any(not _count(v) for v in counts.values()):
        return unknown
    if direct:
        c, o, u, s = (counts[k] for k in ('candidate_count', 'omitted_count', 'unresolved_count', 'selected_count'))
        if o is not None and (c is None or o > c):
            return unknown
        if status == _ALL and (None in (c, o, u, s) or o != 0 or u != 0 or c != s):
            return unknown
        if status == _OMITTED and (o is None or o == 0):
            return unknown
    return {'state': 'REPORTED', 'scope': scope, 'count_unit': unit,
            'status': status, 'counts': counts}


def summarize_iam_coverage(result):
    """Project coverage counts without inferring a grant or accepting external evidence.

    Callers must supply an existing internal planned composition result, not
    user-uploaded summaries. Shape checks do not establish provenance. Missing
    or invalid sections never become zero or complete. Original diagnostic
    reason codes remain in the existing engine result, not copied here.
    """
    if type(result) is not dict or type(result.get('schema')) is not str:
        raise ValueError('Unsupported planned IAM composition result')
    model = _SCHEMAS.get(result['schema'])
    if (model is None or result.get('source') != model[0] or result.get('layer') != 'PLANNED'
            or result.get('authorization_status') != 'UNKNOWN' or result.get('complete') is not False
            or result.get('live_observation') is not False or result.get('inventory_registration') != 'NOT_PERFORMED'):
        raise ValueError('Unsupported planned IAM composition result')
    mode = model[1]
    direct = _section(result.get('selection_coverage'), _DIRECT[mode],
                      ('candidate_count', 'omitted_count', 'unresolved_count', 'selected_count'), direct=True)
    project = _section(result.get('project_selection_coverage'), _SCREEN if mode == 'CROSS_MODULE' else {},
                       ('scanned_module_instance_count', 'scanned_iam_declaration_count',
                        'outside_consumer_iam_declaration_count', 'unresolved_module_branch_count'))
    links = _section(result.get('project_grant_links'), _LINKS if mode == 'CROSS_MODULE' else {},
                     ('additional_target_link_candidate_count', 'unresolved_target_declaration_count',
                      'unresolved_expansion_template_count'))
    # A missing predecessor cannot authorize a downstream screening claim.
    if project['state'] == 'REPORTED' and direct['state'] != 'REPORTED':
        project = _section({}, {}, tuple(project['counts']))
    if links['state'] == 'REPORTED' and project['state'] != 'REPORTED':
        links = _section({}, {}, tuple(links['counts']))
    return {'schema': 'cloudpath-iac-iam-coverage-summary-v1', 'source': model[0],
            'mode': mode, 'layer': 'PLANNED', 'authorization_status': 'UNKNOWN',
            'effective_policy_set_complete': False, 'live_observation': False,
            'inventory_registration': 'NOT_PERFORMED', 'sections': {
                'direct_selection': direct, 'project_declaration_screening': project,
                'outside_consumer_target_links': links},
            'limitations': ['SUBMITTED_INPUT_SCOPE_ONLY', 'COUNT_UNITS_NOT_ADDITIVE',
                            'LINKS_NOT_VERIFIED_POLICY_DOCUMENTS', 'EFFECTIVE_AUTHORIZATION_UNVERIFIED']}
