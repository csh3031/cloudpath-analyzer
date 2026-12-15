"""Compare explicitly supplied CIDR declarations, never deployed membership.

No provider execution, remote lookup or effective policy interpretation.
"""
from ipaddress import ip_network
from backend.iac.resource_address import resource_kind, parse_reference

LIST = 'aws_ec2_managed_prefix_list'
ENTRY = 'aws_ec2_managed_prefix_list_entry'
LIMIT = 512
TYPES = {LIST, ENTRY}


def project_declared_prefix_lists(resources, states, *, plan):
    """Return internal verified declarations by exact list address."""
    lists = {r.id: r for r in resources if r.provider == 'aws' and resource_kind(r.id) == LIST}
    attached = {a: [] for a in lists}
    unresolved_owner = False

    def known(r, field):
        return not plan or states.get(r.id, {}).get(field) == 'PLANNED_VALUE'

    for r in resources:
        if resource_kind(r.id) != ENTRY:
            continue
        value = r.attributes.get('prefix_list_id')
        owner = parse_reference(value, attribute='id', wrapped_only=True, aws_only=True) if isinstance(value, str) and len(value) <= 1024 else None
        if r.provider != 'aws' or owner not in lists or not known(r, 'prefix_list_id'):
            unresolved_owner = True
        else:
            attached[owner].append(r)
    result = {}
    for address, r in lists.items():
        attrs = r.attributes
        try:
            if unresolved_owner or any(k in attrs for k in ('dynamic', 'count', 'for_each', 'provider')):
                raise ValueError('ownership')
            family = attrs.get('address_family')
            capacity = attrs.get('max_entries')
            if not all(known(r, k) for k in ('address_family', 'max_entries')) or family not in ('IPv4', 'IPv6') or type(capacity) is not int or capacity < 1:
                raise ValueError('list metadata')
            entries = attached[address]
            if 'entry' in attrs:
                # Do not infer that a provider-generated inline list belongs to standalone resources.
                if entries or not known(r, 'entry') or not isinstance(attrs['entry'], list):
                    raise ValueError('mixed or masked ownership')
                rows = attrs['entry']
                if any(not isinstance(row, dict) or set(row) - {'cidr', 'description'} for row in rows):
                    raise ValueError('unsupported entry')
                cidrs = [row.get('cidr') for row in rows]
            elif entries:
                if plan and states.get(address, {}).get('entry') != 'NOT_PROVIDED':
                    raise ValueError('unknown inline state')
                if any(not known(e, 'cidr') or any(k in e.attributes for k in ('dynamic', 'count', 'for_each', 'provider')) for e in entries):
                    raise ValueError('unknown standalone entry')
                cidrs = [e.attributes.get('cidr') for e in entries]
            else:
                raise ValueError('missing entries are not empty evidence')
            if len(cidrs) > min(LIMIT, capacity):
                raise ValueError('entry count')
            normalized = set()
            for value in cidrs:
                if not isinstance(value, str) or len(value) > 64 or '/' not in value or '%' in value:
                    raise ValueError('CIDR')
                net = ip_network(value, strict=True)
                if net.version != int(family[-1]) or str(net) in normalized:
                    raise ValueError('address family or duplicate')
                normalized.add(str(net))
            result[address] = (family, capacity, frozenset(normalized))
        except (ValueError, TypeError):
            result[address] = None
    return result


def compare_prefix_lists(left, right, states):
    l = project_declared_prefix_lists(left, {}, plan=False)
    r = project_declared_prefix_lists(right, states, plan=True)
    return [{'address': a, 'field': 'prefix_list_entries',
             'status': 'NOT_COMPARABLE' if l.get(a) is None or r.get(a) is None else
                       'SAME_DECLARED_PREFIX_LIST' if l[a] == r[a] else 'DIFFERENT_DECLARED_PREFIX_LIST'}
            for a in sorted(l.keys() | r.keys())]
