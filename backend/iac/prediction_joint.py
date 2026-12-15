"""Correlate asserted directional policies over two conditional IPv4 envelopes."""

from collections import Counter
from hashlib import sha256
import json

from backend.iac.prediction_domain import _evaluate_domain, _network
from backend.iac.prediction_policy import _fields, _integer, _rule_boundaries, _rules, _verdict


SCHEMA = 'cloudpath-conditional-ipv4-joint-policy-v1'
MAX_WORK = 350_000
REQUEST_LAYERS = {
    'source_sg_egress': 'sg',
    'source_nacl_egress': 'nacl',
    'source_route': 'route',
    'destination_nacl_ingress': 'nacl',
    'destination_sg_ingress': 'sg',
}
RESPONSE_LAYERS = {
    'destination_nacl_egress': 'nacl',
    'destination_route': 'route',
    'source_nacl_ingress': 'nacl',
}
_OPERANDS = {
    'source': (('destination_nacl_ingress', 'destination_sg_ingress'),
               ('destination_nacl_egress', 'destination_route')),
    'destination': (('source_sg_egress', 'source_nacl_egress', 'source_route'),
                    ('source_nacl_ingress',)),
}


def _compile(layers, names, protocol, port):
    _fields(layers, names)
    return {name: (kind, _rules(layers[name], kind, protocol, port), layers[name]['complete_assertion'])
            for name, kind in names.items()}


def _conjunction(outcomes):
    outcomes = set(outcomes)
    if outcomes.intersection(('DENY', 'BLACKHOLE', 'NO_ROUTE')):
        return 'DENY'
    return 'UNKNOWN' if 'UNKNOWN' in outcomes else 'ALLOW'


def _bounds(domain, checks):
    lo, hi = domain[0][0], domain[-1][1]
    return sorted({bound for a,b in domain for bound in (a,b+1)} |
                  _rule_boundaries((rules for _,rules,_ in checks), lo, hi))


def _runs(domain, bounds, checks):
    """Each member of a run matches exactly the same rules in both directions."""
    index = 0
    for start, end in zip(bounds, bounds[1:]):
        while index < len(domain) and domain[index][1] < start:
            index += 1
        if index == len(domain) or start < domain[index][0]:
            continue
        signature = tuple(_conjunction(
            _verdict(kind, [rule for rule in rules if rule[0] <= start and end-1 <= rule[1]], complete)
            for kind,rules,complete in layer) for layer in checks)
        yield start, end-1, signature


def _signature_counts(runs):
    counts = Counter()
    for start, end, signature in runs:
        counts[signature] += end-start+1
    return counts


def _distinct_pairs(source, destination):
    # Take the product of classes, then subtract the equal-address diagonal.
    # Work is proportional to partitions, including for a shared /16 subnet.
    left, right = _signature_counts(source), _signature_counts(destination)
    pairs = Counter({(a,b): n*m for a,n in left.items() for b,m in right.items()})
    equal = i = j = 0
    while i < len(source) and j < len(destination):
        a,b,x = source[i]
        c,d,y = destination[j]
        overlap = max(0, min(b,d)-max(a,c)+1)
        if overlap:
            pairs[x,y] -= overlap
            equal += overlap
        i += b <= d
        j += d <= b
    return +pairs, equal


def _coverage(counts):
    total = sum(counts.values())
    if not total or counts['UNKNOWN']:
        return 'UNKNOWN'
    if counts['ALLOW'] == total:
        return 'ALL'
    return 'SPLIT_ENVELOPE' if counts['ALLOW'] else 'NONE'


def _summary(counts):
    return {'coverage': _coverage(counts), 'candidate_pairs': sum(counts.values()),
            'counts': {kind: counts[kind] for kind in ('ALLOW','DENY','UNKNOWN')}}


def evaluate_joint_policy(loaded, request):
    """Evaluate the modelled predicate without enumerating or allocating IPs."""
    _fields(request, ('source_domain','destination_domain','protocol','source_port','destination_port',
                      'assume_tracked_response','request_layers','response_layers'))
    protocol = request['protocol']
    tracked = request['assume_tracked_response']
    if protocol not in ('TCP','UDP') or type(tracked) is not bool:
        raise ValueError('Invalid joint policy protocol or response premise')
    source_port = _integer(request['source_port'], 1, 65535)
    destination_port = _integer(request['destination_port'], 1, 65535)
    compiled = _compile(request['request_layers'], REQUEST_LAYERS, protocol, destination_port)
    compiled.update(_compile(request['response_layers'], RESPONSE_LAYERS, protocol, source_port))
    reports, domains = {}, {}
    for name in _OPERANDS:
        term = request[name+'_domain']
        reports[name], domains[name] = _evaluate_domain(loaded, term)
        if term['hypothesis'] is not None or term['cidrs']:
            raise ValueError('Joint policy requires an unselected candidate envelope')
    resources = {report['resource'] for report in reports.values()}
    if len(resources) != 2:
        raise ValueError('Distinct joint policy endpoints required')
    result = {
        'schema': SCHEMA, 'status': 'UNKNOWN', 'reason': None, 'base_identity': loaded[1],
        'request_sha256': sha256(json.dumps(request, sort_keys=True, separators=(',',':')).encode()).hexdigest(),
        'policy_source': 'USER_ASSERTED_DIRECTIONAL_IPV4_POLICY', 'domains': reports,
        'attachment_status': 'NOT_VERIFIED', 'allocation_status': 'NOT_VERIFIED',
        'feasible_predicate': 'UNKNOWN', 'connectivity_status': 'NOT_EVALUATED',
        'assume_tracked_response': tracked, 'candidate_pairs': None, 'same_address_pairs_excluded': None,
        'incomplete_layers': [name for name,(_,_,complete) in compiled.items() if not complete],
        'request': None, 'conditional_response': None, 'round_trip': None,
    }
    if not all(domains.values()):
        return {**result, 'reason': 'ENDPOINT_DOMAIN_UNRESOLVED'}
    src, dst = (reports[name]['scope'] for name in _OPERANDS)
    if src['vpc'] != dst['vpc']:
        return {**result, 'reason': 'JOINT_POLICY_VPC_UNSUPPORTED'}
    snapshot = loaded[2]
    envelopes = {row['resource']: _network(row['cidr_envelope'])
                 for row in snapshot['iac_common_model']['address_constraints'] if row['resource'] in resources}
    a,b = (envelopes[reports[name]['resource']] for name in _OPERANDS)
    if (src['subnet'] == dst['subnet'] and a != b) or (src['subnet'] != dst['subnet'] and a.overlaps(b)):
        return {**result, 'reason': 'SUBNET_CIDR_CONFLICT'}
    checks = {key: [tuple(compiled[name] for name in layer) for layer in operand]
              for key,operand in _OPERANDS.items()}
    bounds = {key: _bounds(domains[key], [check for layer in value for check in layer])
              for key,value in checks.items()}
    work = sum((len(bounds[key])-1)*sum(len(rules)+1 for layer in value for _,rules,_ in layer)
               for key,value in checks.items())
    if work > MAX_WORK:
        return {**result, 'reason': 'JOINT_POLICY_WORK_LIMIT'}
    source, destination = (list(_runs(domains[key], bounds[key], checks[key])) for key in _OPERANDS)
    pairs, equal = _distinct_pairs(source, destination)
    if not pairs:
        return {**result, 'reason': 'NO_DISTINCT_CANDIDATES', 'candidate_pairs': 0, 'same_address_pairs_excluded': equal}
    forward, reply, round_trip = Counter(), Counter(), Counter()
    for (src,dst), count in pairs.items():
        request_outcome = _conjunction((src[0], dst[0]))
        forward[request_outcome] += count
        outcome = request_outcome
        if request_outcome == 'ALLOW':
            outcome = _conjunction((src[1], dst[1], 'ALLOW' if tracked else 'UNKNOWN'))
            reply[outcome] += count
        round_trip[outcome] += count
    return {**result, 'status': 'CONDITIONAL_PAIR_ENVELOPE', 'candidate_pairs': sum(pairs.values()),
            'same_address_pairs_excluded': equal, 'request': _summary(forward),
            'conditional_response': _summary(reply), 'round_trip': _summary(round_trip)}
