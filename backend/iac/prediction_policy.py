"""Conditional, asserted IPv4 policy evidence, not a path or AWS policy verdict.

All three layers use the same address domain as a peer/destination operand.
No attachment, direction, return-state, next-hop or completeness inference.
"""
import hashlib
import json
from collections import Counter
from backend.iac.prediction_domain import _evaluate_domain, _network, MAX_TERMS


def _fields(obj, names):
    if not isinstance(obj, dict) or set(obj) != set(names):
        raise ValueError('Invalid policy fields')


def _integer(v, lo, hi):
    if type(v) is not int or not lo <= v <= hi:
        raise ValueError('Invalid policy integer')
    return v


def _rules(obj, layer, protocol, port):
    _fields(obj, ('complete_assertion', 'rules'))
    if type(obj['complete_assertion']) is not bool or not isinstance(obj['rules'], list) or len(obj['rules']) > MAX_TERMS:
        raise ValueError('Invalid policy scope or rule limit')
    rules = []
    numbers = set()
    for rule in obj['rules']:
        if layer == 'route':
            _fields(rule, ('cidr','state'))
        else:
            _fields(rule, ('cidr','protocol','ports') if layer == 'sg' else ('cidr','protocol','ports','number','action'))
        net = _network(rule['cidr'])
        lo, hi = int(net.network_address), int(net.broadcast_address)
        if layer == 'route':
            state = rule['state']
            if state not in ('ACTIVE','BLACKHOLE','UNKNOWN'):
                raise ValueError('Invalid route state')
            rules.append((lo,hi,net.prefixlen,state))
            continue
        proto, ports = rule['protocol'], rule['ports']
        if proto not in ('TCP','UDP','ALL'):
            raise ValueError('Unsupported protocol')
        if proto == 'ALL':
            if ports is not None: raise ValueError('ALL must have null ports')
            match = True
        else:
            if not isinstance(ports,list) or len(ports)!=2: raise ValueError('Invalid port range')
            start,end = (_integer(p,0,65535) for p in ports)
            if start>end: raise ValueError('Reversed port range')
            match = proto == protocol and start <= port <= end
        if layer == 'nacl':
            number = _integer(rule['number'],1,32766)
            if number in numbers or rule['action'] not in ('ALLOW','DENY'):
                raise ValueError('Duplicate NACL number or invalid action')
            numbers.add(number)
            if match: rules.append((lo,hi,number,rule['action']))
        elif match:
            rules.append((lo,hi,0,'ALLOW'))
    return rules


def _verdict(layer, matches, complete):
    if not complete: return 'UNKNOWN'
    if layer == 'sg': return 'ALLOW' if matches else 'DENY'
    if layer == 'nacl': return min(matches,key=lambda r:r[2])[3] if matches else 'DENY'
    if not matches: return 'NO_ROUTE'
    longest = max(r[2] for r in matches)
    best = [r for r in matches if r[2] == longest]
    # Without route origin/priority and next-hop evidence, even identical states
    # on duplicate prefixes cannot establish a unique selected route.
    return best[0][3] if len(best)==1 else 'UNKNOWN'


def _rule_boundaries(rule_sets, lo, hi):
    return {x for rules in rule_sets for a,b,_,_ in rules for x in (a,b+1) if lo < x <= hi}


def evaluate_policy(loaded, request):
    """Partition a conditional outer envelope, without enumerating addresses.

    A complete_assertion is user-supplied, not observed rule completeness.
    ACTIVE means the asserted longest-prefix route state, not forwarding.
    No combined allow/path verdict or feasible-set claim is returned.
    """
    _fields(request, ('domain','protocol','port','sg','nacl','route'))
    protocol = request['protocol']
    if protocol not in ('TCP','UDP'): raise ValueError('Unsupported packet protocol')
    port = _integer(request['port'],0,65535)
    layers = ('sg','nacl','route')
    compiled = {k:_rules(request[k],k,protocol,port) for k in layers}
    base, domain = _evaluate_domain(loaded,request['domain'])
    totals = {k:Counter() for k in layers}
    joints = Counter()
    # At most twice the rule count plus two partitions, independent of
    # the number of excluded addresses. Sweep disjoint domain intervals once.
    if domain:
        lo,hi = domain[0][0],domain[-1][1]
        boundaries = sorted({lo,hi+1} | _rule_boundaries(compiled.values(), lo, hi))
        i = 0
        for a,b in zip(boundaries,boundaries[1:]):
            n = 0
            while i<len(domain) and domain[i][0]<b:
                c,d = domain[i]
                n += max(0,min(b-1,d)-max(a,c)+1)
                if d>=b: break
                i += 1
            if not n: continue
            outcomes = tuple(_verdict(k,[r for r in compiled[k] if r[0]<=a<=r[1]],request[k]['complete_assertion']) for k in layers)
            for k,v in zip(layers,outcomes): totals[k][v] += n
            joints[outcomes] += n
    return {'schema':'cloudpath-conditional-ipv4-policy-v1',
            'request_sha256':hashlib.sha256(json.dumps(request,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'domain':base, 'policy_source':'USER_ASSERTED_NORMALIZED_IPV4_RULES',
            'scope':'SAME_ADDRESS_OPERAND_ONLY', 'attachment_status':'NOT_VERIFIED',
            'return_session_status':'NOT_EVALUATED','connectivity_status':'NOT_EVALUATED',
            'feasible_predicate':'UNKNOWN','policy_layers':{
                k:{'complete_assertion':request[k]['complete_assertion'],
                   'conditional_counts':dict(sorted(totals[k].items())),
                   'conditional_status':next(iter(totals[k])) if len(totals[k])==1 else ('SPLIT_ENVELOPE' if totals[k] else 'UNKNOWN')}
                for k in layers},
            'joint_counts':[dict(zip(layers,outcomes))|{'candidate_count':n} for outcomes,n in sorted(joints.items())]}
