"""Compare explicitly mapped source-bound relationships without matching native IDs."""

from ipaddress import IPv4Address

from backend.iac.common_model import LINK_FIELDS, MAX_ROWS
from backend.iac.resource_address import resource_kind


SCHEMA = 'cloudpath-inventory-relationship-map-v1'
SOURCES = (
    ('hcl', 'TERRAFORM_HCL', 'EXACT_HCL_DECLARATION_LINK'),
    ('plan', 'TERRAFORM_PLAN_JSON', 'RESOLVED_PLAN_ID_LINK'),
    ('inventory', 'AWS_INVENTORY_JSON', 'SUPPLIED_INVENTORY_ID_LINK'),
)
COMPARE_KINDS = frozenset(LINK_FIELDS) | {'aws_vpc'}


def _rows(loaded, expected):
    model = loaded[2].get('iac_common_model', {})
    rows = model.get('resources', ())
    if model.get('source') != expected or len(rows) > MAX_ROWS:
        raise ValueError('Invalid or excessive comparison source')
    index = {row['address']: row for row in rows}
    if len(index) != len(rows):
        raise ValueError('Duplicate comparison resource')
    return index


def _same_kind(logical, observed, indexes):
    kind = resource_kind(logical)
    return (kind in COMPARE_KINDS and resource_kind(observed) == kind
            and indexes[0].get(logical, {}).get('kind') == kind
            and indexes[1].get(logical, {}).get('kind') == kind
            and indexes[2].get(observed, {}).get('kind') == kind)


def _target_scope(address, field, index, evidence, logical_ids):
    record = next((r for r in index[address]['relationships'] if r['field'] == field), {})
    targets = record.get('targets', ())
    # Missing groups or associations in a supplied inventory can normalize to
    # an empty list. Keep empty projections incomparable in all three sources.
    if record.get('value_status') in ('SENSITIVE','UNKNOWN_AFTER_APPLY','AMBIGUOUS','UNRESOLVED_REFERENCE_OR_VALUE'):
        return record['value_status'], None
    if record.get('evidence') != evidence or not targets:
        return 'RELATIONSHIP_NOT_ESTABLISHED', None
    if not all(target in logical_ids for target in targets):
        return 'TARGET_NOT_MAPPED', None
    return evidence, frozenset(logical_ids[target] for target in targets)


def _private_ipv4(resource, state):
    if state in ('SENSITIVE','UNKNOWN_AFTER_APPLY','AMBIGUOUS','UNRESOLVED_REFERENCE_OR_VALUE'):
        return state, None
    ip = resource.attributes.get('private_ip')
    if state == 'NOT_PROVIDED' or ip is None:
        return 'NOT_PROVIDED', None
    try:
        if not isinstance(ip,str):
            raise ValueError('Expected IPv4 address')
        return state, IPv4Address(ip)
    except ValueError:
        return 'UNRESOLVED_REFERENCE_OR_VALUE', None


def _endpoint_addresses(mapping, triples):
    indexes = [{r.id:r for r in loaded[0]} for loaded in triples]
    states = {row['resource']:row['attributes'] for row in triples[1][2]['plan_attribute_status']}
    rows = []
    for logical, observed in sorted(mapping.items()):
        if resource_kind(logical) != 'aws_instance':
            continue
        states_and_ips = [
            _private_ipv4(indexes[0][logical],'HCL_PRESENT_UNVERIFIED'),
            _private_ipv4(indexes[1][logical],states.get(logical,{}).get('private_ip','NOT_PROVIDED')),
            _private_ipv4(indexes[2][observed],'INVENTORY_PRESENT_UNVERIFIED'),
        ]
        ips = [ip for _,ip in states_and_ips]
        rows.append({'address':logical, 'field':'private_ip', 'status':
                     'NOT_COMPARABLE' if None in ips else 'SAME_IPV4_VALUE' if ips[0] == ips[1] == ips[2] else 'DIFFERENT_IPV4_VALUE',
                     'source_evidence':{name:state for (name,_,_),(state,_) in zip(SOURCES,states_and_ips)}})
    return rows


def compare_inventory_relationships(hcl, plan, inventory, assertion, *, file_fingerprints):
    """Compare same-kind mapped rows; disclose logical addresses and status only."""
    if (type(assertion) is not dict or set(assertion) != {'schema','files','addresses'}
            or assertion.get('schema') != SCHEMA or assertion.get('files') != file_fingerprints):
        raise ValueError('Invalid relationship map or source file fingerprint mismatch')
    mapping = assertion['addresses']
    if (type(mapping) is not dict or not 1 <= len(mapping) <= MAX_ROWS
            or any(not isinstance(a,str) or not 0 < len(a) <= 1000
                   for pair in mapping.items() for a in pair)
            or len(set(mapping.values())) != len(mapping)):
        raise ValueError('Provide a bounded one-to-one relationship map')
    triples = (hcl, plan, inventory)
    indexes = [_rows(loaded, expected) for loaded, (_,expected,_) in zip(triples,SOURCES)]
    if not all(_same_kind(logical,observed,indexes) for logical,observed in mapping.items()):
        raise ValueError('Map must reference the same resource kind in all three inputs')
    left = {address:address for address in mapping}
    right = {observed:logical for logical,observed in mapping.items()}
    rows = []
    counts = dict(SAME_RELATIONSHIP=0,DIFFERENT_RELATIONSHIP=0,NOT_COMPARABLE=0)
    for logical, observed in sorted(mapping.items()):
        for field in LINK_FIELDS.get(indexes[0][logical]['kind'], ()):
            scopes = [_target_scope(address,field,index,evidence,aliases)
                      for address,index,(_,_,evidence),aliases in
                      zip((logical,logical,observed),indexes,SOURCES,(left,left,right))]
            targets = [target for _,target in scopes]
            if any(target is None for target in targets):
                status = 'NOT_COMPARABLE'
            else:
                status = 'SAME_RELATIONSHIP' if targets[0] == targets[1] == targets[2] else 'DIFFERENT_RELATIONSHIP'
            counts[status] += 1
            rows.append({'address':logical,'field':field,'status':status,
                         'source_evidence':{name:state for (name,_,_),(state,_) in zip(SOURCES,scopes)},
                         'pairwise':{f'{SOURCES[i][0]}_{SOURCES[j][0]}':
                                     'NOT_COMPARABLE' if targets[i] is None or targets[j] is None else
                                     'SAME_TARGETS' if targets[i] == targets[j] else 'DIFFERENT_TARGETS'
                                     for i,j in ((0,1),(0,2),(1,2))}})
    return {
        'schema':'cloudpath-inventory-relationship-comparison-v1',
        'source_identities':{name:loaded[1] for (name,_,_),loaded in zip(SOURCES,triples)},
        'mapping_source':'USER_ASSERTED', 'deployment_identity':'NOT_VERIFIED',
        'source_authenticity':'NOT_VERIFIED', 'source_freshness':'NOT_VERIFIED',
        'live_observation':False, 'connectivity':'NOT_EVALUATED',
        'policy_equivalence':'NOT_EVALUATED',
        'mapped_resources':len(mapping),
        'source_projection_incomplete':{name:loaded[2]['iac_common_model']['incomplete']
                                        for (name,_,_),loaded in zip(SOURCES,triples)},
        'counts':counts, 'rows':rows, 'endpoint_ipv4':_endpoint_addresses(mapping,triples),
    }
