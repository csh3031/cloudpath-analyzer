"""Offline composition of explicitly selected, corroborated Plan policy links.

Selected documents are not a complete identity policy set or deployed authority.
No registration, live calls, or returned policy/request values.
"""
import re
from backend.iac.iam_policy_evaluation import (
    MAX_PLAN, MAX_REQUEST, _bounded_json, evaluate_planned_iam_policy,
)
from backend.iac.plan_adapter import load_plan, _mask_at
from backend.iac.resource_address import resource_kind
from backend.aws.s3_authorization_evidence import PRINCIPAL

_MISSING = object()
_ACTIONS = (['no-op'], ['create'], ['update'], ['delete', 'create'], ['create', 'delete'])
_POLICY_ARN = re.compile(r'arn:aws:iam::([0-9]{12}):policy/[A-Za-z0-9_+=,.@/-]{1,512}', re.ASCII)


def _plan_link_context(doc, snapshot):
    """Shared validated Plan field and provider lookup; no values exported."""
    eligible = {r['address']: r['kind'] for r in snapshot['iac_common_model']['iam_declarations']['resources']}
    rows, changes = {}, {}
    pending = [doc['planned_values']['root_module']]
    while pending:
        m = pending.pop()
        rows.update({r['address']: r for r in m.get('resources', []) if r.get('mode') == 'managed'})
        pending.extend(m.get('child_modules', []))
    changes.update({r['address']: r for r in doc['resource_changes'] if r.get('mode') == 'managed' and not r.get('deposed')})

    def field(a, key):
        if a not in eligible or a not in rows or a not in changes:
            return _MISSING
        row, cr = rows[a], changes[a]
        c = cr['change']
        if c.get('actions') not in _ACTIONS or any(k in cr and cr[k] != row.get(k) for k in ('type', 'name', 'provider_name')):
            return _MISSING
        masks = [row.get('sensitive_values'), c.get('after_sensitive'), c.get('after_unknown')]
        if any(not isinstance(m, dict) or _mask_at(m, key) is not False for m in masks):
            return _MISSING
        v, after = row.get('values', {}), c.get('after')
        if not isinstance(after, dict) or key not in v or key not in after or type(v[key]) is not type(after[key]) or v[key] != after[key]:
            return _MISSING
        return v[key]

    # The Plan's provider_name alone cannot establish alias/account scope.
    # Initially qualify only root configuration addresses; module provider
    # inheritance and cross-module mappings require separate implementation.
    config = doc.get('configuration')
    root_config = config.get('root_module') if isinstance(config, dict) else None
    provider_config = config.get('provider_config') if isinstance(config, dict) else None
    config_rows = root_config.get('resources') if isinstance(root_config, dict) else None
    def provider(a):
        if not isinstance(config_rows, list) or not isinstance(provider_config, dict) or a.startswith('module.'):
            return None
        declaration = a.split('[', 1)[0]
        matches = [r for r in config_rows if isinstance(r, dict) and r.get('address') == declaration and r.get('mode') == 'managed']
        if len(matches) != 1:
            return None
        key = matches[0].get('provider_config_key')
        p = provider_config.get(key) if isinstance(key, str) and key else None
        if not isinstance(p, dict) or p.get('full_name') != 'registry.terraform.io/hashicorp/aws':
            return None
        return key
    return eligible, rows, changes, field, provider


def compose_planned_iam_policies(plan_raw, principal_address, selections, request_raw, *, check_selection_coverage=False):
    """Assess a bounded selected direct identity grant + boundary, never effective access.

    selections: list of {policy: address, attachment: address or None}; inline
    policies use None. Boundary is resolved by exact known ARN in the Plan.
    Group grants, external policies, and unselected documents are not composed.
    """
    if type(check_selection_coverage) is not bool:
        raise ValueError("Invalid selection coverage mode")
    def address(a):
        return isinstance(a, str) and len(a) <= 1000 and resource_kind(a) is not None
    if not address(principal_address) or not isinstance(selections, list) or not 1 <= len(selections) <= 8:
        raise ValueError('Invalid selected principal or policy set')
    if any(not isinstance(s, dict) or set(s) != {'policy', 'attachment'} or not address(s['policy']) or
           (s['attachment'] is not None and not address(s['attachment'])) for s in selections):
        raise ValueError('Invalid policy selection')
    if len({s['policy'] for s in selections}) != len(selections):
        raise ValueError('Duplicate selected policy')
    attachments = [s['attachment'] for s in selections if s['attachment'] is not None]
    if len(set(attachments)) != len(attachments):
        raise ValueError('Duplicate selected attachment')
    doc = _bounded_json(plan_raw, MAX_PLAN)
    req = _bounded_json(request_raw, MAX_REQUEST)
    # Reuse full request validation even if the selected principal is unavailable.
    first = evaluate_planned_iam_policy(plan_raw, selections[0]['policy'], request_raw)
    _, identity, snapshot = load_plan(plan_raw)
    result = {'schema': 'cloudpath-iac-planned-iam-composition-v1', 'input_identity': identity,
              'request_identity': first['request_identity'], 'source': 'TERRAFORM_PLAN_JSON',
              'layer': 'PLANNED', 'scope': 'EXPLICIT_SELECTED_DIRECT_POLICY_SET_ONLY',
              'principal_status': 'UNKNOWN', 'provider_scope': 'UNCONFIRMED', 'identity_documents': [], 'boundary_status': 'UNKNOWN',
              'selected_identity_status': 'UNKNOWN', 'selected_grant_status': 'UNKNOWN',
              'authorization_status': 'UNKNOWN', 'complete': False, 'live_observation': False,
              'inventory_registration': 'NOT_PERFORMED'}
    if check_selection_coverage:
        result['selection_coverage'] = {
            'scope': 'SUBMITTED_PLAN_ROOT_STANDALONE_DIRECT_POLICIES_ONLY',
            'status': 'UNKNOWN', 'reason_codes': ['PREREQUISITES_UNRESOLVED'],
            'candidate_count': None, 'omitted_count': None,
            'unresolved_count': None, 'selected_count': len(selections),
            'effective_policy_set_complete': False,
        }
    if doc.get('complete') is not True or doc.get('deferred_changes') or doc.get('action_invocations'):
        return result
    match = PRINCIPAL.fullmatch(req['principal_arn'])
    if match[1] != req['bucket_account']:
        return result
    eligible, rows, changes, field, provider = _plan_link_context(doc, snapshot)
    provider_key = provider(principal_address)
    if provider_key is None:
        return result
    result['provider_scope'] = 'SAME_ROOT_CONFIGURATION_KEY_REQUIRED'
    kind = match[2]
    if eligible.get(principal_address) != 'aws_iam_' + kind or field(principal_address, 'arn') != req['principal_arn']:
        return result
    name = field(principal_address, 'name')
    if not isinstance(name, str) or not name or name != req['principal_arn'].rsplit('/', 1)[-1]:
        return result
    result['principal_status'] = 'MATCHING_PLANNED_IDENTIFIER_CANDIDATE'

    def managed_arn(a):
        v = field(a, 'arn')
        m = _POLICY_ARN.fullmatch(v) if isinstance(v, str) else None
        return v if eligible.get(a) == 'aws_iam_policy' and m and m[1] == match[1] else _MISSING

    # A duplicate planned identifier is ambiguous even when explicitly selected.
    if sum(field(a, 'arn') == req['principal_arn'] for a, k in eligible.items() if k == 'aws_iam_' + kind) != 1:
        result['principal_status'] = 'UNKNOWN'
        return result
    def document(a):
        evaluated = first if a == selections[0]['policy'] else evaluate_planned_iam_policy(plan_raw, a, request_raw)
        return evaluated['document_match_status'] if evaluated['document_status'] == 'NORMALIZED' else 'UNKNOWN'
    statuses = []
    for s in selections:
        p, a = s['policy'], s['attachment']
        linked = False
        if a is None and eligible.get(p) == 'aws_iam_' + kind + '_policy' and provider(p) == provider_key:
            linked = field(p, kind) == name
        elif a is not None and eligible.get(a) == 'aws_iam_' + kind + '_policy_attachment' and provider(a) == provider(p) == provider_key:
            arn = managed_arn(p)
            linked = (arn is not _MISSING and field(a, 'policy_arn') == arn and field(a, kind) == name and
                      sum(managed_arn(t) == arn for t in eligible if eligible[t] == 'aws_iam_policy') == 1)
        status = document(p) if linked else 'UNKNOWN'
        statuses.append(status)
        result['identity_documents'].append({'selection_index': len(statuses)-1, 'link_status': 'MATCHING_PLANNED_VALUES_CANDIDATE' if linked else 'UNKNOWN', 'document_match_status': status})
    if 'EXPLICIT_DENY' in statuses:
        identity_status = 'EXPLICIT_DENY'
    elif 'UNKNOWN' in statuses:
        identity_status = 'UNKNOWN'
    elif 'ALLOW_CANDIDATE' in statuses:
        identity_status = 'ALLOW_CANDIDATE'
    else:
        identity_status = 'NO_MATCHING_ALLOW'
    result['selected_identity_status'] = identity_status
    b = field(principal_address, 'permissions_boundary')
    if b is None:
        boundary = 'NOT_APPLICABLE_IN_SELECTED_PLAN'
    elif isinstance(b, str):
        candidates = [a for a in eligible if managed_arn(a) == b]
        boundary = document(candidates[0]) if len(candidates) == 1 and provider(candidates[0]) == provider_key else 'UNKNOWN'
    else:
        boundary = 'UNKNOWN'
    result['boundary_status'] = boundary
    if 'EXPLICIT_DENY' in (identity_status, boundary):
        result['selected_grant_status'] = 'EXPLICIT_DENY_CANDIDATE'
    elif 'UNKNOWN' in (identity_status, boundary):
        pass
    elif 'NO_MATCHING_ALLOW' in (identity_status, boundary):
        result['selected_grant_status'] = 'SELECTED_GRANT_NO_ALLOW_CANDIDATE'
    elif identity_status == 'ALLOW_CANDIDATE' and boundary in ('ALLOW_CANDIDATE', 'NOT_APPLICABLE_IN_SELECTED_PLAN'):
        result['selected_grant_status'] = 'SELECTED_GRANT_ALLOW_CANDIDATE'
    if check_selection_coverage:
        result['selection_coverage'] = _selection_coverage(
            rows, changes, eligible, kind, principal_address, name, provider_key,
            field, provider, managed_arn, selections, result,
        )
    return result


def _selection_coverage(rows, changes, eligible, kind, principal_address, name,
                        provider_key, field, provider, managed_arn, selections, result):
    """Compare selections against submitted standalone candidates, never live IAM.

    Unknown links and unsupported grant mechanisms prevent a positive coverage
    result. No policy documents, identifier values, or resource addresses escape.
    The caller has already validated the principal, Plan and request.
    """
    candidates = set()
    unresolved = set()
    reasons = set()
    inline = 'aws_iam_' + kind + '_policy'
    attachment = inline + '_attachment'
    # A policy ARN index avoids quadratic scans over the submitted Plan.
    arn_index = {}
    for a, k in eligible.items():
        if k == 'aws_iam_policy':
            arn = managed_arn(a)
            if arn is not _MISSING:
                arn_index.setdefault(arn, []).append(a)
    for a, row in rows.items():
        k = row.get('type')
        if k in (inline, attachment):
            target = field(a, kind)
            if not isinstance(target, str) or not target:
                unresolved.add(a); reasons.add('DIRECT_TARGET_UNRESOLVED')
                continue
            if target != name:
                continue
            if provider(a) != provider_key or eligible.get(a) != k:
                unresolved.add(a); reasons.add('DIRECT_SCOPE_UNRESOLVED')
                continue
            if k == inline:
                candidates.add((a, None))
            else:
                arn = field(a, 'policy_arn')
                matches = arn_index.get(arn, []) if isinstance(arn, str) else []
                if len(matches) != 1 or provider(matches[0]) != provider_key:
                    unresolved.add(a); reasons.add('MANAGED_POLICY_LINK_UNRESOLVED')
                else:
                    candidates.add((matches[0], a))
        elif isinstance(k, str) and k.startswith('aws_iam_') and k not in {
            'aws_iam_role', 'aws_iam_user', 'aws_iam_policy',
            'aws_iam_instance_profile', 'aws_iam_openid_connect_provider',
            'aws_iam_saml_provider',
        }:
            # Unsupported IAM resources may affect grants (e.g. generic/exclusive
            # attachments, group membership). Do not guess they are unrelated.
            unresolved.add(a); reasons.add('OTHER_IAM_DECLARATION_UNMODELED')
    # Embedded legacy role policy fields are not standalone resources. Detect
    # their presence in values or masks without treating absence as proof.
    row = rows[principal_address]
    change = changes[principal_address]['change']
    for key in ('inline_policy', 'managed_policy_arns'):
        containers = (row.get('values'), row.get('sensitive_values'),
                      change.get('after'), change.get('after_unknown'),
                      change.get('after_sensitive'))
        if any(isinstance(m, dict) and key in m for m in containers):
            v = field(principal_address, key)
            if v is _MISSING or (v is not None and v != []):
                unresolved.add(principal_address); reasons.add('EMBEDDED_POLICY_UNMODELED')
    selected = {(s['policy'], s['attachment']) for s in selections}
    omitted = candidates - selected
    if omitted:
        reasons.add('DIRECT_CANDIDATE_NOT_SELECTED')
    if selected - candidates:
        reasons.add('SELECTED_LINK_NOT_CORROBORATED')
    if any(d['document_match_status'] == 'UNKNOWN' for d in result['identity_documents']):
        reasons.add('SELECTED_DOCUMENT_UNRESOLVED')
    if result['boundary_status'] == 'UNKNOWN':
        reasons.add('BOUNDARY_UNRESOLVED')
    if omitted:
        status = 'OMITTED_DIRECT_CANDIDATES'
    elif reasons:
        status = 'UNKNOWN'
    else:
        status = 'ALL_SUBMITTED_STANDALONE_DIRECT_CANDIDATES_SELECTED'
    return {
        'scope': 'SUBMITTED_PLAN_ROOT_STANDALONE_DIRECT_POLICIES_ONLY',
        'status': status, 'reason_codes': sorted(reasons),
        'candidate_count': len(candidates), 'omitted_count': len(omitted),
        'unresolved_count': len(unresolved), 'selected_count': len(selected),
        'effective_policy_set_complete': False,
    }
