"""Bounded common IaC evidence projection. Not a graph or policy evaluator.

No raw policy values, native IDs or dependency candidates are copied here.
Validated IPv4 subnet envelope candidates are a separate explicit projection.
Exact HCL declarations and resolved Plan ID links have separate provenance. A common address is not proof of deployment identity.
"""
from backend.iac.resource_address import resource_kind, parse_reference
from backend.iac.common_policy import FIELDS as INLINE_FIELDS, normalized_inline, MAX_WORK as POLICY_WORK
from backend.iac.plan_detail import address_constraints
from backend.iac.iam_projection import project_iam_declarations

MAX_ROWS = 300
MAX_WORK = 4096
MAX_TARGETS = 300
# Direct, typed relations only. Nested policies and unsupported providers are
# deliberately excluded from this first common-model contract.
LINKS = {
    'vpc_id': ('aws_vpc', False), 'subnet_id': ('aws_subnet', False),
    'subnet_ids': ('aws_subnet', True),
    'vpc_security_group_ids': ('aws_security_group', True),
    'security_groups': ('aws_security_group', True),
    'security_group_id': ('aws_security_group', False),
    'source_security_group_id': ('aws_security_group', False),
    'referenced_security_group_id': ('aws_security_group', False),
    'route_table_id': ('aws_route_table', False),
    'network_acl_id': ('aws_network_acl', False),
}
POLICY_FIELDS = {
    'aws_security_group': ('ingress', 'egress'),
    'aws_network_acl': ('ingress', 'egress'),
    'aws_route_table': ('route', 'propagating_vgws'),
    'aws_route': ('destination_cidr_block', 'destination_ipv6_cidr_block', 'gateway_id', 'nat_gateway_id'),
    'aws_security_group_rule': ('type', 'protocol', 'from_port', 'to_port', 'cidr_blocks'),
    'aws_vpc_security_group_ingress_rule': ('ip_protocol', 'from_port', 'to_port', 'cidr_ipv4', 'cidr_ipv6'),
    'aws_vpc_security_group_egress_rule': ('ip_protocol', 'from_port', 'to_port', 'cidr_ipv4', 'cidr_ipv6'),
    'aws_network_acl_rule': ('rule_number', 'egress', 'protocol', 'rule_action', 'cidr_block', 'from_port', 'to_port'),
}
# Constrain field semantics by source resource type as well as target type.
LINK_FIELDS = {
    'aws_subnet': ('vpc_id',),
    'aws_instance': ('subnet_id', 'vpc_security_group_ids'),
    'aws_network_interface': ('subnet_id', 'security_groups'),
    'aws_security_group': ('vpc_id',),
    'aws_network_acl': ('vpc_id', 'subnet_ids'),
    'aws_route_table': ('vpc_id',),
    'aws_internet_gateway': ('vpc_id',),
    'aws_nat_gateway': ('subnet_id',),
    'aws_route_table_association': ('subnet_id', 'route_table_id'),
    'aws_main_route_table_association': ('vpc_id', 'route_table_id'),
    'aws_network_acl_association': ('subnet_id', 'network_acl_id'),
    'aws_network_acl_rule': ('network_acl_id',),
    'aws_route': ('route_table_id',),
    'aws_security_group_rule': ('security_group_id', 'source_security_group_id'),
    'aws_vpc_security_group_ingress_rule': ('security_group_id', 'referenced_security_group_id'),
    'aws_vpc_security_group_egress_rule': ('security_group_id', 'referenced_security_group_id'),
}
PLAN_STATES = {'PLANNED_VALUE', 'UNKNOWN_AFTER_APPLY', 'SENSITIVE', 'NOT_PROVIDED',
               'UNRESOLVED_REFERENCE_OR_VALUE', 'AMBIGUOUS'}


def project_common_model(resources, *, source, provenance=(), flattened_module_references=False):
    if source not in ('TERRAFORM_HCL', 'TERRAFORM_PLAN_JSON', 'AWS_INVENTORY_JSON'):
        raise ValueError('Unsupported common IaC evidence source')
    plan = source == 'TERRAFORM_PLAN_JSON'
    inventory = source == 'AWS_INVENTORY_JSON'
    presence = ('PLANNED_VALUE' if plan else
                'INVENTORY_PRESENT_UNVERIFIED' if inventory else 'HCL_PRESENT_UNVERIFIED')
    relation_evidence = ('RESOLVED_PLAN_ID_LINK' if plan else
                         'SUPPLIED_INVENTORY_ID_LINK' if inventory else 'EXACT_HCL_DECLARATION_LINK')
    states = {p['resource']: p for p in provenance}
    if len(resources) > MAX_ROWS:
        raise ValueError('Common IaC resource limit exceeded')
    index = {r.id: r for r in resources}
    if len(index) != len(resources):
        raise ValueError('Duplicate common IaC resource address')
    eligible = {a: resource_kind(a) for a,r in index.items()
                if len(a) <= 1000 and r.provider == 'aws' and (not plan or r.name == a)
                and resource_kind(a) in (set(LINK_FIELDS) | set(POLICY_FIELDS) | {'aws_vpc'})}
    incomplete = len(eligible) != len(index)
    work = MAX_WORK
    targets_left = MAX_TARGETS
    rows = []
    policy_budget = [POLICY_WORK]
    for address, kind in sorted(eligible.items()):
        attrs = index[address].attributes
        p = states.get(address, {})
        def status(field):
            if plan:
                s = p.get('attributes', {}).get(field, 'NOT_PROVIDED')
                return s if s in PLAN_STATES else 'UNRESOLVED_REFERENCE_OR_VALUE'
            # HCL source does not carry authoritative provider sensitivity masks.
            # Never export the attribute value or label it as known/non-sensitive.
            return presence if field in attrs else 'NOT_PROVIDED'
        row = {'address': address, 'kind': kind, 'native_id_status':
               p.get('native_id_status') if plan and p.get('native_id_status') in PLAN_STATES
               else 'NOT_PROVIDED' if plan else presence if inventory else 'NOT_OBSERVED', 'relationships': [],
               'policy_fields': {f: status(f) for f in POLICY_FIELDS.get(kind, ())}}
        for field in LINK_FIELDS.get(kind, ()):
            work -= 1
            if work < 0:
                incomplete = True
                break
            state = status(field)
            rel = {'field': field, 'value_status': state, 'targets': [], 'evidence': 'NOT_ESTABLISHED'}
            row['relationships'].append(rel)
            if state != presence:
                continue
            target_kind, multiple = LINKS[field]
            value = attrs.get(field)
            seq = value if multiple else [value]
            if not isinstance(seq, list) or len(seq) > MAX_TARGETS or len(seq) > work:
                incomplete = True
                continue
            work -= len(seq)
            found = [parse_reference(v, attribute='id', wrapped_only=True, aws_only=True) if isinstance(v, str) and len(v) <= 1024 else None for v in seq]
            if any(eligible.get(t) != target_kind for t in found):
                if inventory:
                    incomplete = True
                continue
            found = sorted(set(found))
            if len(found) > targets_left:
                incomplete = True
                continue
            targets_left -= len(found)
            rel.update(targets=found, evidence=relation_evidence)
        if inventory:
            rows.append(row)
            continue
        row['inline_policy_projection'] = {f: normalized_inline(index[address], f, source=source,
            states=p.get('attributes', {}), kinds=eligible, budget=policy_budget)[0]
            for f in INLINE_FIELDS.get(kind, ())}
        if 'LIMIT_EXCEEDED' in row['inline_policy_projection'].values():
            incomplete = True
        rows.append(row)
    result = {'schema': 'cloudpath-iac-evidence-v1', 'source': source,
            'resources': rows, 'incomplete': incomplete, 'connectivity_status': 'NOT_EVALUATED',
            'policy_equivalence': 'NOT_EVALUATED',
            'address_constraints': [] if inventory else address_constraints(resources, provenance, source=source)}
    if inventory:
        return result
    iam = project_iam_declarations(resources, source=source, provenance=provenance)
    if iam['resources']:
        result['iam_declarations'] = iam
    if not plan:
        from backend.iac.managed_services import project_hcl_services
        services = project_hcl_services(resources, flattened_module_references=flattened_module_references)
        if services['resources']:
            result['managed_services'] = services
    return result
