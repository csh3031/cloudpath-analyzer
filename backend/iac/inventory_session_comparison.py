"""Compare a submitted static TCP scenario across explicitly mapped sources."""

from itertools import combinations

from backend.analyzer.session_analyzer import stop_evidence
from backend.aws.session_evidence import analyze_observed_session
from backend.iac.session_projection import FLAGS, _selected, compare_direct_sessions

SCHEMA = 'cloudpath-inventory-session-comparison-v1'
_SOURCES = ('hcl', 'plan', 'inventory')
_DIRECTIONS = ('request', 'response')
_CANDIDATES = {'PASS': 'ALLOW_CANDIDATE', 'REACHABLE': 'ALLOW_CANDIDATE', 'BLOCKED': 'BLOCKED'}


def _direction(status, steps):
    stop = next((stage for stage, verdict, mode in steps
                 if verdict in ('UNKNOWN', 'BLOCKED') and mode in ('PREDICTED_PATH', 'CONDITIONAL_CHECK')),
                None)
    return dict(status=status, candidate=_CANDIDATES.get(status, status), first_stop=stop, steps=steps)


def _observed_direction(status, rows):
    result = _direction(status, [[r['stage'], r['status'], r['evaluation_mode']] for r in rows])
    stop = next((r for r in rows if r['stage'] == result['first_stop']
                 and r['evaluation_mode'] in ('PREDICTED_PATH', 'CONDITIONAL_CHECK')), None)
    if stop:
        fallback = 'DIRECT_FORWARDING_UNCONFIRMED' if stop['stage'] == 'ROUTE_LOOKUP' else 'ENDPOINT_EVIDENCE_UNCONFIRMED'
        result['first_stop_evidence'] = (stop_evidence(stop['reason'], stop['evidence'].get('rule_number'))
                                         or stop_evidence(fallback))
    return result


def _compare_direction(left, right):
    statuses = (left['candidate'], right['candidate'])
    if any(value not in ('ALLOW_CANDIDATE', 'BLOCKED') for value in statuses):
        return 'INCONCLUSIVE'
    return 'SAME_DIRECTIONAL_CANDIDATE' if statuses[0] == statuses[1] else 'DIFFERENT_DIRECTIONAL_CANDIDATES'


def compare_inventory_session(hcl, plan, inventory, inventory_raw, mapping, relationships, request):
    """Use existing engines and compare directional candidates under shared assumptions.

    The caller has already validated the supplied map and the exact upload hashes.
    """
    direct = compare_direct_sessions(hcl, plan, request, include_stop_evidence=True)
    result = dict(schema=SCHEMA, status='NOT_COMPARABLE', reason=None, live_observation=False,
                  effective_policy_equivalence='NOT_EVALUATED', deployment_identity='NOT_VERIFIED',
                  mapping_source='USER_ASSERTED', response_conditional=True,
                  source_identities=relationships['source_identities'], sources={}, pairwise={})
    if request['protocol'] != 'tcp':
        return dict(result, reason='INVENTORY_COMPARISON_TCP_ONLY')
    if (any(request[name] is not True for name in FLAGS if name != 'assume_unmodified_default_nacl')
            or request['assume_unmodified_default_nacl']):
        return dict(result, reason='COMPARISON_ASSUMPTIONS_NOT_ALIGNED')
    if direct['status'] == 'NOT_COMPARABLE':
        return dict(result, reason=direct['reason'])

    indexes = [{resource.id: resource for resource in loaded[0]} for loaded in (hcl, inventory)]
    addresses = {row['address']: row['status'] for row in relationships['endpoint_ipv4']}
    ips = []
    for role in ('source_resource', 'destination_resource'):
        logical = request[role]
        if addresses.get(logical) != 'SAME_IPV4_VALUE':
            return dict(result, reason='INVENTORY_ENDPOINT_IPV4_NOT_ALIGNED')
        declared = _selected(indexes[0], logical)
        supplied = _selected(indexes[1], mapping[logical])
        if (declared is None or supplied is None
                or supplied != (declared[0], mapping.get(declared[1]), mapping.get(declared[2]))):
            return dict(result, reason='INVENTORY_ENDPOINT_SCOPE_NOT_ALIGNED')
        ips.append(declared[0])
    observed = analyze_observed_session(inventory_raw, *ips, request['source_port'], request['destination_port'])
    if observed['input_identity'] != inventory[1]:
        raise ValueError('Inventory analysis identity mismatch')

    for source in ('hcl', 'plan'):
        result['sources'][source] = {}
        for direction in _DIRECTIONS:
            phase = direct[source][direction]
            view = _direction(phase['status'], phase['steps'])
            if 'first_stop_evidence' in phase:
                view['first_stop_evidence'] = phase['first_stop_evidence']
            result['sources'][source][direction] = view
    result['sources']['inventory'] = {
        direction: _observed_direction(observed[direction]['status'],
                                       [row for row in observed['findings'] if row['direction'] == direction])
        for direction in _DIRECTIONS
    }
    pairwise = {
        f'{left}_{right}': {
            direction: _compare_direction(result['sources'][left][direction], result['sources'][right][direction])
            for direction in _DIRECTIONS
        }
        for left, right in combinations(_SOURCES, 2)
    }
    statuses = {status for checks in pairwise.values() for status in checks.values()}
    if 'DIFFERENT_DIRECTIONAL_CANDIDATES' in statuses:
        status = 'DIFFERENT_DIRECTIONAL_CANDIDATES'
    elif 'INCONCLUSIVE' in statuses:
        status = 'INCONCLUSIVE'
    else:
        status = 'SAME_DIRECTIONAL_CANDIDATES'
    return dict(result, status=status, pairwise=pairwise)
