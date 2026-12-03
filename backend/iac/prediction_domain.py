"""Offline conditional IPv4 address domain evidence; never allocation or path admission.

Use only internally loaded snapshot tuples. Exclusions and standard AWS reservation
semantics are explicitly asserted by the user, not discovered inventory.
"""
from ipaddress import IPv4Address, IPv4Network
import re
import hashlib
import json
from backend.iac.plan_detail import address_constraints
from backend.iac.resource_address import resource_kind

MAX_ITEMS = 300
MAX_TERMS = 256
IDENTITY = re.compile(r'sha256-(?:files-v1|hcl-root-v2|hcl-project-v1|plan-v2):[0-9a-f]{64}\Z')


def _ip(value):
    if not isinstance(value, str) or len(value) > 15:
        raise ValueError('Invalid IPv4 address')
    return int(IPv4Address(value))


def _network(value):
    if not isinstance(value, str) or len(value) > 18 or '/' not in value:
        raise ValueError('Invalid IPv4 CIDR')
    net = IPv4Network(value, strict=True)
    if str(net) != value:
        raise ValueError('Noncanonical IPv4 CIDR')
    return net


def _subtract(lo, hi, excluded):
    start = lo
    result = []
    for n in sorted(set(excluded)):
        if n < start or n > hi:
            continue
        if n > start:
            result.append((start, n-1))
        start = n+1
    if start <= hi:
        result.append((start, hi))
    return result


def _merge(intervals):
    result = []
    for lo, hi in sorted(intervals):
        if result and lo <= result[-1][1]+1:
            result[-1] = (result[-1][0], max(hi, result[-1][1]))
        else:
            result.append((lo, hi))
    return result


def _coverage(domain, cidrs):
    if not domain:
        return 'UNKNOWN', 0
    allowed = _merge((int(n.network_address), int(n.broadcast_address)) for n in cidrs)
    hits = sum(max(0, min(b,d)-max(a,c)+1) for a,b in domain for c,d in allowed)
    size = sum(b-a+1 for a,b in domain)
    return ('ALL' if hits == size else 'NONE' if hits == 0 else 'SPLIT_ENVELOPE'), hits


def _evaluate_domain(loaded, request):
    """Evaluate explicit CIDR union and optional one-address hypothesis.

    A nonempty outer envelope is not evidence of a nonempty feasible set.
    Conditional coverage is separate from feasible verdict and connectivity.
    No returned resource object can be fed to the legacy session analyzer.
    """
    required = {'base_identity','resource','standard_aws_reservations','excluded_ipv4','cidrs','hypothesis'}
    if not isinstance(request, dict) or set(request) != required:
        raise ValueError('Invalid prediction request fields')
    resources, identity, snapshot = loaded
    if not isinstance(identity, str) or not IDENTITY.fullmatch(identity) or request['base_identity'] != identity:
        raise ValueError('Input identity mismatch')
    resource = request['resource']
    if not isinstance(resource, str) or not 0 < len(resource) <= 1000 or type(request['standard_aws_reservations']) is not bool:
        raise ValueError('Invalid domain scope or assumption')
    if len(resources) > MAX_ITEMS or len({r.id for r in resources}) != len(resources):
        raise ValueError('Resource identity or limit')
    for key in ('excluded_ipv4','cidrs'):
        if not isinstance(request[key], list) or len(request[key]) > MAX_TERMS:
            raise ValueError('Invalid or excessive domain terms')
    excluded = {_ip(v) for v in request['excluded_ipv4']}
    cidrs = [_network(v) for v in request['cidrs']]
    hyp = request['hypothesis']
    if hyp is not None and (not isinstance(hyp, dict) or set(hyp) != {'ipv4','approved'} or hyp['approved'] is not True):
        raise ValueError('Hypothesis requires explicit approval')
    chosen = _ip(hyp['ipv4']) if hyp is not None else None
    common = snapshot.get('iac_common_model', {})
    source = common.get('source')
    if source not in ('TERRAFORM_HCL','TERRAFORM_PLAN_JSON') or ((snapshot.get('input_type') == 'TERRAFORM_PLAN_JSON') != (source == 'TERRAFORM_PLAN_JSON')):
        raise ValueError('Unsupported input evidence source')
    provenance = snapshot.get('plan_attribute_status', []) if source == 'TERRAFORM_PLAN_JSON' else []
    rows = address_constraints(resources, provenance, source=source)
    candidate = next((r for r in rows if r['resource'] == resource), None)
    result = {'schema':'cloudpath-conditional-ipv4-domain-v1','base_identity':identity,'source':source,
              'request_sha256':hashlib.sha256(json.dumps(request,sort_keys=True,separators=(',', ':')).encode()).hexdigest(),
              'resource':resource,'scope':None,'status':'UNKNOWN','reason':None,
              'conditional_cidr_coverage':'UNKNOWN','feasible_predicate':'UNKNOWN',
              'allocation_status':'NOT_VERIFIED','connectivity_status':'NOT_EVALUATED',
              'input_analysis_restricted':snapshot.get('analysis_restricted') is not False,
              'candidate_count':None,'matching_count':None,'hypothesis':None}
    if candidate is None or candidate not in common.get('address_constraints', []):
        return {**result,'reason':'MEMBERSHIP_OR_IP_STATE_NOT_ESTABLISHED'}, []
    net = _network(candidate['cidr_envelope'])
    result['scope'] = {k:candidate[k] for k in ('subnet','vpc')}
    if not request['standard_aws_reservations'] or not 16 <= net.prefixlen <= 28:
        return {**result,'reason':'STANDARD_SUBNET_RESERVATIONS_NOT_ESTABLISHED'}, []
    lo,hi = int(net.network_address)+4,int(net.broadcast_address)-1
    if any(not int(net.network_address) <= v <= int(net.broadcast_address) for v in excluded):
        raise ValueError('Exclusion outside selected subnet')
    # Known literal addresses in the same exact subnet are conflicts, not observed allocations.
    # Plan masks must authorize use; never consult raw masked values.
    states = {p['resource']:p['attributes'] for p in provenance}
    conflict = set()
    uncertain = False
    for r in resources:
        if r.id == resource:
            continue
        if r.provider != 'aws' or resource_kind(r.id) not in ('aws_instance','aws_network_interface'):
            continue
        a = r.attributes
        if any(k in a for k in ('provider','count','for_each','dynamic')) or (source == 'TERRAFORM_PLAN_JSON' and (r.name != r.id or states.get(r.id,{}).get('subnet_id') != 'PLANNED_VALUE')):
            uncertain = True
            continue
        if a.get('subnet_id') != '${'+candidate['subnet']+'.id}':
            if not isinstance(a.get('subnet_id'),str) or not any(x.provider=='aws' and resource_kind(x.id)=='aws_subnet' and a['subnet_id']=='${'+x.id+'.id}' for x in resources):
                uncertain = True
            continue
        for field in ('private_ip','private_ips'):
            if field not in a:
                continue
            if source == 'TERRAFORM_PLAN_JSON' and states.get(r.id,{}).get(field) != 'PLANNED_VALUE':
                uncertain = True
                continue
            vals = [a[field]] if field == 'private_ip' else a[field]
            if not isinstance(vals,list) or len(vals)>MAX_TERMS:
                uncertain = True
                continue
            for val in vals:
                try: n = _ip(val)
                except ValueError:
                    uncertain = True
                    continue
                if lo <= n <= hi: conflict.add(n)
                else: uncertain = True
    domain = _subtract(lo,hi,excluded|conflict)
    coverage,hits = _coverage(domain,cidrs)
    size = sum(b-a+1 for a,b in domain)
    result.update(status='CONDITIONAL_OUTER_DOMAIN' if size else 'UNKNOWN',
                  reason=None if size else 'EMPTY_OUTER_DOMAIN',candidate_count=size,matching_count=hits,
                  conditional_cidr_coverage=coverage,known_conflict_count=len(conflict),
                  inventory_completeness='NOT_ESTABLISHED',unresolved_other_endpoint_evidence=uncertain,
                  reservations='USER_ASSERTED_STANDARD_AWS_IPV4',exclusions='USER_ASSERTED_AND_VISIBLE_LITERAL_CONFLICTS')
    if chosen is not None:
        valid = any(a<=chosen<=b for a,b in domain)
        result['hypothesis']={'status':'HYPOTHETICAL_CANDIDATE_ONLY' if valid else 'REJECTED',
                              'cidr_match':(any(int(n.network_address)<=chosen<=int(n.broadcast_address) for n in cidrs) if valid else None),
                              'uniqueness':'NOT_ESTABLISHED','applied':False}
    return result, domain


def evaluate_domain(loaded, request):
    """Public domain report; keep candidate intervals internal."""
    return _evaluate_domain(loaded, request)[0]
