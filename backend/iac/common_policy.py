"""Bounded inline IPv4 policy projection; never a path evaluator.

Compare supported normalized rule sets only, not whole-resource or AWS policy
semantics. Internal tuples contain policy data; public evidence exports status
only. No hash of policy values is exposed (low entropy values are guessable).
"""
from ipaddress import ip_network
from backend.iac.resource_address import resource_kind, parse_reference

MAX_RULES = 128
MAX_ATOMS = 512
MAX_WORK = 4096
FIELDS = {'aws_security_group': ('ingress', 'egress'),
          'aws_network_acl': ('ingress', 'egress'), 'aws_route_table': ('route',)}
EMPTY_FIELDS = {'ipv6_cidr_blocks', 'security_groups', 'prefix_list_ids',
                'ipv6_cidr_block', 'destination_ipv6_cidr_block',
                'destination_prefix_list_id', 'nat_gateway_id', 'gateway_id',
                'transit_gateway_id', 'vpc_peering_connection_id', 'network_interface_id',
                'instance_id', 'egress_only_gateway_id', 'local_gateway_id',
                'carrier_gateway_id', 'core_network_arn', 'vpc_endpoint_id'}


def _cidr(value):
    if not isinstance(value, str) or len(value) > 64 or '/' not in value:
        raise ValueError('unsupported CIDR')
    net = ip_network(value, strict=True)
    if net.version != 4:
        raise ValueError('unsupported address family')
    return str(net)


def _ports(row):
    p = row.get('protocol')
    if type(p) not in (str, int) or str(p).lower() not in ('tcp', 'udp', '6', '17', '-1'):
        raise ValueError('unsupported protocol')
    p = {'tcp': 6, '6': 6, 'udp': 17, '17': 17, '-1': -1}[str(p).lower()]
    lo, hi = row.get('from_port'), row.get('to_port')
    if type(lo) is not int or type(hi) is not int or not 0 <= lo <= hi <= 65535:
        raise ValueError('unsupported port')
    if p == -1 and (lo, hi) != (0, 0):
        raise ValueError('unsupported all protocol ports')
    return p, lo, hi


def normalized_inline(resource, field, *, source, states=None, kinds=None, budget=None):
    """Return internal canonical tuples or a value-free reason. Strict subset."""
    states = states or {}; kinds = kinds or {}; budget = budget if budget is not None else [MAX_WORK]
    kind = resource_kind(resource.id); attrs = resource.attributes
    if source not in ('TERRAFORM_HCL', 'TERRAFORM_PLAN_JSON'):
        return 'UNSUPPORTED_SOURCE', None
    if resource.provider != 'aws' or field not in FIELDS.get(kind, ()):
        return 'UNSUPPORTED_POLICY', None
    if source == 'TERRAFORM_PLAN_JSON' and states.get(field) != 'PLANNED_VALUE':
        return 'VALUE_UNAVAILABLE', None
    if field not in attrs:
        return 'VALUE_UNAVAILABLE', None
    if any(k in attrs for k in ('provider', 'count', 'for_each', 'dynamic')):
        return 'UNSUPPORTED_POLICY', None
    rows = attrs[field]
    if not isinstance(rows, list): return 'UNSUPPORTED_POLICY', None
    if len(rows) > MAX_RULES or len(rows) > budget[0]: return 'LIMIT_EXCEEDED', None
    budget[0] -= len(rows)
    atoms = set(); unique = set(); atom_count = 0
    try:
        for raw in rows:
            if not isinstance(raw, dict) or len(raw) > 32: raise ValueError('unsupported rule')
            row = {k:v for k,v in raw.items() if not (k == 'description' or
                   (k in EMPTY_FIELDS and (v is None or v == '' or v == [])) or
                   (k == 'self' and v is False))}
            if kind == 'aws_security_group':
                if set(row) != {'protocol','from_port','to_port','cidr_blocks'}: raise ValueError('unsupported SG rule')
                peers = row['cidr_blocks']
                if not isinstance(peers,list) or not peers: raise ValueError('unsupported peers')
                if len(peers) > MAX_ATOMS - atom_count or len(peers) > budget[0]: return 'LIMIT_EXCEEDED', None
                budget[0] -= len(peers); atom_count += len(peers)
                ports = _ports(row)
                atoms.update((*ports, _cidr(peer)) for peer in peers)
            elif kind == 'aws_network_acl':
                if set(row) != {'rule_no','action','protocol','from_port','to_port','cidr_block'}: raise ValueError('unsupported ACL rule')
                n, action = row['rule_no'],row['action']
                if type(n) is not int or not 1 <= n <= 32766 or n in unique or action not in ('allow','deny'): raise ValueError('unsupported ACL order')
                unique.add(n); atoms.add((n,action,*_ports(row),_cidr(row['cidr_block'])))
            else:
                targets = set(row) - {'cidr_block'}
                if 'cidr_block' not in row or len(targets) != 1: raise ValueError('unsupported route')
                dest = _cidr(row['cidr_block']); key = next(iter(targets)); v = row[key]
                if key == 'gateway_id' and v == 'local': target = 'local'
                elif key in ('gateway_id','nat_gateway_id'):
                    target = parse_reference(v, attribute='id', wrapped_only=True, aws_only=True) if isinstance(v,str) and len(v)<=1024 else None
                    if kinds.get(target) != {'gateway_id':'aws_internet_gateway','nat_gateway_id':'aws_nat_gateway'}[key]: raise ValueError('unsupported route target')
                else: raise ValueError('unsupported route target')
                if dest in unique: raise ValueError('duplicate route')
                unique.add(dest); atoms.add((dest,key,target))
    except (ValueError, TypeError):
        return 'UNSUPPORTED_POLICY', None
    return 'NORMALIZED_INLINE_SUBSET', tuple(sorted(atoms))


def compare_inline(left, right, field, *, left_source, right_source, left_states=None,
                   right_states=None, left_kinds=None, right_kinds=None):
    """Same logical address only; no claim of complete policy equivalence."""
    if left.id != right.id:
        return 'NOT_COMPARABLE'
    a,x = normalized_inline(left,field,source=left_source,states=left_states,kinds=left_kinds)
    b,y = normalized_inline(right,field,source=right_source,states=right_states,kinds=right_kinds)
    if a != 'NORMALIZED_INLINE_SUBSET' or b != a: return 'NOT_COMPARABLE'
    return 'SAME_NORMALIZED_RULES' if x == y else 'DIFFERENT_NORMALIZED_RULES'
