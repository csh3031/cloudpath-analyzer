"""Bounded, value-free IaC IAM declaration evidence, not IAM inventory.

No ARN, policy text, names, inferred account or authorization result. Resource
addresses are input labels, not deployed identifiers. Plan status is supplied by
its adapter; HCL exact references are declaration candidates only.
"""
from backend.iac.resource_address import resource_kind, parse_reference

FIELDS = {
    'aws_iam_role': ('name', 'name_prefix', 'path', 'assume_role_policy', 'permissions_boundary', 'inline_policy', 'managed_policy_arns'),
    'aws_iam_user': ('name', 'name_prefix', 'path', 'permissions_boundary'),
    'aws_iam_group': ('name', 'path'),
    'aws_iam_policy': ('name', 'name_prefix', 'path', 'policy'),
    'aws_iam_role_policy': ('name', 'name_prefix', 'role', 'policy'),
    'aws_iam_user_policy': ('name', 'name_prefix', 'user', 'policy'),
    'aws_iam_group_policy': ('name', 'name_prefix', 'group', 'policy'),
    'aws_iam_role_policy_attachment': ('role', 'policy_arn'),
    'aws_iam_user_policy_attachment': ('user', 'policy_arn'),
    'aws_iam_group_policy_attachment': ('group', 'policy_arn'),
    'aws_iam_instance_profile': ('name', 'name_prefix', 'path', 'role'),
    'aws_iam_user_group_membership': ('user', 'groups'),
    'aws_iam_group_membership': ('name', 'group', 'users'),
}
LINKS = {
    'role': ('aws_iam_role', ('name', 'id')),
    'user': ('aws_iam_user', ('name', 'id')),
    'group': ('aws_iam_group', ('name', 'id')),
    'policy_arn': ('aws_iam_policy', ('arn',)),
    'permissions_boundary': ('aws_iam_policy', ('arn',)),
}
IAM_IDENTITY_FIELDS = {kind: attrs for kind, attrs in LINKS.values()}
STATES = {'PLANNED_VALUE', 'NOT_PROVIDED', 'UNKNOWN_AFTER_APPLY', 'SENSITIVE', 'UNRESOLVED_REFERENCE_OR_VALUE'}


def hcl_iam_relationship_slot(kind, path):
    if len(path) == 1 and path[0] in FIELDS.get(kind, ()) and path[0] in LINKS:
        target, attrs = LINKS[path[0]]
        return (target,), attrs, False
    return None


def project_iam_declarations(resources, *, source, provenance):
    plan = source == 'TERRAFORM_PLAN_JSON'
    index = {r.id: r for r in resources}
    evidence = {p['resource']: p for p in provenance}
    states = {a: p.get('iam_field_status', {}) for a, p in evidence.items()}
    eligible = {a: resource_kind(a) for a, r in index.items()
                if len(a) <= 1000 and r.provider == 'aws' and resource_kind(a) in FIELDS
                and (not plan or r.name == a)}
    rows = []
    for a, kind in sorted(eligible.items()):
        attrs = index[a].attributes
        # Do not infer expansion or provider identity from an unsupported HCL declaration.
        restricted = not plan and any(k in attrs for k in ('provider', 'count', 'for_each', 'dynamic'))
        fields, links = {}, []
        for f in FIELDS[kind]:
            if plan:
                st = states.get(a, {}).get(f, 'UNRESOLVED_REFERENCE_OR_VALUE')
                fields[f] = st if st in STATES else 'UNRESOLVED_REFERENCE_OR_VALUE'
            else:
                fields[f] = 'HCL_PRESENT_UNVERIFIED' if f in attrs else 'NOT_PROVIDED'
            if plan or restricted or f not in LINKS or f not in attrs:
                continue
            value = attrs[f]
            if not isinstance(value, str) or len(value) > 1024:
                continue
            target_kind, allowed = LINKS[f]
            target = next((t for attr in allowed if (t := parse_reference(value, attribute=attr, wrapped_only=True, aws_only=True))), None)
            if eligible.get(target) != target_kind:
                continue
            if any(k in index[target].attributes for k in ('provider', 'count', 'for_each', 'dynamic')):
                continue
            links.append({'field': f, 'target': target, 'evidence': 'HCL_DECLARATION_CANDIDATE'})
        row = {'address': a, 'kind': kind, 'field_status': fields, 'relationship_candidates': links}
        if plan:
            # Dependency detail is separate from exact HCL declarations; never
            # promote configuration references into resolved planned values.
            row['plan_relationship_detail'] = evidence.get(a, {}).get('iam_relationship_detail', [])
        rows.append(row)
    result = {'schema': 'cloudpath-iac-iam-declarations-v1', 'source': source, 'layer': 'PLANNED',
            'resources': rows, 'inventory_registration': 'NOT_PERFORMED',
            'authorization_status': 'NOT_EVALUATED', 'complete': False}
    if plan:
        result['relationship_detail_incomplete'] = any(evidence.get(a, {}).get('iam_relationship_detail_incomplete', True) for a in eligible)
    return result
