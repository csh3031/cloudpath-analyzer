"""Value-free mask detail for supported Plan network fields. Never a policy input."""

MAX_DETAIL_NODES = 128
MAX_DETAIL_DEPTH = 8


def masked_paths(values, allowed_fields):
    """Return bounded paths and status, never raw data or arbitrary map keys.

    Only visit mask paths with true markers. An ancestor true marker terminates
    traversal. Keep parent masks conservative even when detail is truncated.
    """
    out = []
    budget = MAX_DETAIL_NODES
    truncated = False

    def visit(path, unknown, sensitive_a, sensitive_b, depth):
        nonlocal budget, truncated
        if budget <= 0 or depth > MAX_DETAIL_DEPTH:
            truncated = True
            return
        budget -= 1
        if sensitive_a is True or sensitive_b is True:
            out.append({'path': path, 'status': 'SENSITIVE'})
            return
        if unknown is True:
            # A nested sensitive mask must not be lost under an unknown parent.
            if any(isinstance(m, (dict, list)) for m in (sensitive_a, sensitive_b)):
                out.append({'path': path, 'status': 'UNKNOWN_OR_SENSITIVE'})
            else:
                out.append({'path': path, 'status': 'UNKNOWN_AFTER_APPLY'})
            return
        ms = (unknown, sensitive_a, sensitive_b)
        if any(isinstance(m, dict) for m in ms):
            for k in sorted(allowed_fields):
                if budget <= 0:
                    truncated = True
                    break
                child = tuple(m.get(k, False) if isinstance(m, dict) else False for m in ms)
                if any(x is not False for x in child):
                    visit(path + [k], *child, depth+1)
            # Unknown field names never leave the parser.
            if any(isinstance(m, dict) and any(k not in allowed_fields for k in m) for m in ms):
                truncated = True
        if any(isinstance(m, list) for m in ms):
            size = max(len(m) for m in ms if isinstance(m, list))
            for i in range(min(size, MAX_DETAIL_NODES)):
                if budget <= 0:
                    truncated = True
                    break
                child = tuple(m[i] if isinstance(m, list) and i < len(m) else False for m in ms)
                visit(path + [i], *child, depth+1)
            if size > MAX_DETAIL_NODES:
                truncated = True
        if any(isinstance(m, dict) for m in ms) and any(isinstance(m, list) for m in ms):
            truncated = True

    for field, ms in values:
        if budget <= 0:
            truncated = True
            break
        visit([field], *ms, 0)
    return {'paths': out, 'detail_incomplete': truncated}


def address_constraints(resources, provenance=(), *, source="TERRAFORM_PLAN_JSON"):
    """Candidate subnet envelope from exact HCL links or known Plan relations, not allocation.

    Only emit a domain for an absent HCL IP or unresolved Plan EC2 IP with a known subnet
    and VPC association. The full subnet envelope is deliberately an
    over-approximation, not an AWS-assignable address pool or path verdict.
    """
    from ipaddress import ip_network
    from backend.iac.resource_address import resource_kind

    if source not in ('TERRAFORM_PLAN_JSON', 'TERRAFORM_HCL'):
        raise ValueError('Unsupported constraint source')
    plan = source == 'TERRAFORM_PLAN_JSON'
    index = {r.id: r for r in resources if r.provider == 'aws' and resource_kind(r.id)
             and (not plan or r.name == r.id)
             and not any(k in r.attributes for k in ('provider', 'count', 'for_each', 'dynamic'))}
    states = {p['resource']: p['attributes'] for p in provenance}

    def known(r, field):
        return states.get(r.id, {}).get(field) == 'PLANNED_VALUE' if plan else field in r.attributes

    def known_target(r, field, kind):
        if not known(r, field):
            return None
        v = r.attributes.get(field)
        if not isinstance(v, str) or not v.startswith('${') or not v.endswith('.id}'):
            return None
        target = index.get(v[2:-4])
        return target if target and resource_kind(target.id) == kind else None

    def known_network(r):
        if not known(r, 'cidr_block'):
            return None
        value = r.attributes.get('cidr_block')
        if not isinstance(value, str):
            return None
        try:
            network = ip_network(value, strict=True)
        except ValueError:
            return None
        return network if network.version == 4 else None

    result = []
    for r in resources:
        if r.id not in index or resource_kind(r.id) != 'aws_instance':
            continue
        if plan:
            if states.get(r.id, {}).get('private_ip') not in ('NOT_PROVIDED', 'UNKNOWN_AFTER_APPLY'):
                continue
        elif 'private_ip' in r.attributes:
            continue
        # Do not infer a primary-address envelope for explicit or unresolved
        # interface attachments. Their membership needs separate evidence.
        if any(k in r.attributes and (not plan or r.attributes[k] not in (None, []))
               for k in ('network_interface', 'primary_network_interface',
                         'network_interface_id', 'security_groups')):
            continue
        subnet = known_target(r, 'subnet_id', 'aws_subnet')
        if subnet is None:
            continue
        vpc = known_target(subnet, 'vpc_id', 'aws_vpc')
        if vpc is None:
            continue
        sn, vn = known_network(subnet), known_network(vpc)
        if sn is None or vn is None or not sn.subnet_of(vn):
            continue
        result.append({'resource': r.id, 'attribute': 'private_ip',
                       'subnet': subnet.id, 'vpc': vpc.id,
                       'cidr_envelope': str(sn), 'source': source,
                       'kind': 'SUBNET_ENVELOPE_CANDIDATE',
                       'allocation_status': 'NOT_EVALUATED',
                       'connectivity_status': 'NOT_EVALUATED'})
    return sorted(result, key=lambda item: item['resource'])
