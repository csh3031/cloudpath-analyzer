"""Shared offline direct-session projection for HCL and admitted Plan inputs.

An admitted Plan's sole validated IPv4 local route is represented by the
legacy router's implicit local entry. HCL explicit routes remain declarations;
we cannot infer their provider validity. Never modify the display snapshot.
"""
from dataclasses import replace
from ipaddress import ip_network
from backend.analyzer.network_acl_analyzer import ref, kind
from backend.analyzer.forwarding_analyzer import _endpoint, _ip
from backend.analyzer.session_analyzer import analyze_session, compact_stop_evidence
from backend.models.diagnostics import CommunicationScenario

FLAGS = ('complete_config', 'complete_nacl_config', 'complete_routing_config',
         'assume_direct_private', 'assume_tracked_response', 'assume_unmodified_default_nacl')
SESSION_FIELDS = {'source_resource', 'destination_resource', 'protocol', 'source_port', 'destination_port', *FLAGS}
MAX_RESOURCES = 300
DIRECT_PLAN_SCOPES = frozenset({
    'DIRECT_KNOWN_IPV4_INLINE_POLICIES',
    'DIRECT_KNOWN_IPV4_EXPLICIT_POLICIES',
    'DIRECT_KNOWN_IPV4_EXPLICIT_CONTEXT',
    'DIRECT_KNOWN_IPV4_EXPLICIT_REPETITION',
    'DIRECT_KNOWN_IPV4_EXPLICIT_MODULES',
})


def certified_local_route(table, vpc_network):
    """Exact subset shared with Plan admission; no replacement/propagation."""
    a = table.attributes
    routes = a.get('route')
    return (vpc_network is not None and vpc_network.version == 4
            and isinstance(routes, list) and len(routes) == 1
            and routes[0] == {'cidr_block': str(vpc_network), 'gateway_id': 'local'}
            and not a.get('propagating_vgws'))


def prepare_session_resources(resources, snapshot):
    if snapshot.get('analysis_restricted') is not False:
        raise ValueError('Session analysis restricted')
    if snapshot.get('input_type') != 'TERRAFORM_PLAN_JSON':
        return resources
    if snapshot.get('plan_session_scope') not in DIRECT_PLAN_SCOPES:
        raise ValueError('Plan session scope not admitted')
    index = {r.id: r for r in resources}
    if len(index) != len(resources):
        raise ValueError('Duplicate resource identity')
    # Guard the exact representation conversion independently of the admission
    # flag. Do not silently discard other routes even in an inconsistent snapshot.
    if any(kind(r) in {'aws_route', 'aws_default_route_table', 'aws_main_route_table_association',
                        'aws_vpc_ipv4_cidr_block_association', 'aws_vpn_gateway_route_propagation'} for r in resources):
        raise ValueError('Unsupported Plan route representation')
    result = []
    for r in resources:
        if kind(r) != 'aws_route_table' and r.resource_type != 'route_table':
            result.append(r)
            continue
        vpc = index.get(ref(r.attributes.get('vpc_id')))
        if (kind(r) != 'aws_route_table' or r.resource_type != 'route_table' or r.provider != 'aws'
                or vpc is None or vpc.provider != 'aws' or kind(vpc) != 'aws_vpc'):
            raise ValueError('Invalid Plan route ownership')
        try:
            cidr = vpc.attributes.get('cidr_block')
            if not isinstance(cidr, str):
                raise ValueError('Invalid CIDR type')
            network = ip_network(cidr, strict=True)
        except (ValueError, TypeError):
            raise ValueError('Invalid Plan local network') from None
        if not certified_local_route(r, network):
            raise ValueError('Uncertified Plan local route')
        result.append(replace(r, attributes={**r.attributes, 'route': []}))
    return result


def evaluate_projected_session(resources, snapshot, scenario, *, complete_routing_config, assume_tracked_response):
    return analyze_session(prepare_session_resources(resources, snapshot), scenario,
                           complete_routing_config=complete_routing_config,
                           assume_tracked_response=assume_tracked_response)


def _selected(index, address):
    r = index.get(address)
    if r is None:
        return None
    a = r.attributes
    ips = a.get('private_ips', [])
    if not isinstance(ips, list):
        return None
    raw = [*ips, *([a['private_ip']] if 'private_ip' in a else [])]
    if not raw or any(_ip(v) is None for v in raw):
        return None
    known = set(map(_ip, raw))
    if len(known) != 1:
        return None
    ip = next(iter(known))
    ctx = _endpoint(index, address, ip)
    return (str(ip), ctx[1].id, ctx[2].id) if ctx else None


def _path(path):
    if not path:
        return None
    lookup = path.get('route_lookup') or {}
    return {'status': path.get('status'), 'path_complete': path.get('path_complete'),
            'route_status': lookup.get('status'), 'stages': [h['stage'] for h in path.get('hops', [])]}


def _summary(result, *, include_stop_evidence=False):
    trace = result['session_trace']
    findings = {f['id']: f for f in result['findings']} if include_stop_evidence else {}
    def phase(row):
        view = {'status': row['status'], 'steps': [[s['stage'], s['status'], s['evaluation_mode']] for s in row['steps']]}
        if include_stop_evidence:
            stop = next((s for s in row['steps'] if s['evaluation_mode'] == 'PREDICTED_PATH'
                         and s['status'] in ('BLOCKED', 'UNKNOWN')), None)
            if stop:
                view['first_stop_evidence'] = compact_stop_evidence(stop, findings)
        return view
    return {'prediction': result['predicted_connectivity'], 'first_blocker_step': result['first_blocker_step'],
            'request': phase(trace['request']), 'response': phase(trace['response']),
            'request_forwarding': _path(result['forwarding']), 'response_forwarding': _path(trace['response']['forwarding'])}


def compare_direct_sessions(hcl, plan, request, *, include_stop_evidence=False):
    """Compare one explicitly specified static scenario, not live equivalence.

    Match exact resource addresses, one known identical IPv4 per endpoint and
    identical subnet/VPC membership; never pair by index or guess allocations.
    The returned evidence contains status/stage data only, not IPs or raw rules.
    """
    if not isinstance(request, dict) or set(request) != SESSION_FIELDS:
        raise ValueError('Invalid session fields')
    if any(not isinstance(request[k], str) or not 0 < len(request[k]) <= 1024 for k in ('source_resource','destination_resource')) or request['source_resource'] == request['destination_resource']:
        raise ValueError('Invalid endpoint addresses')
    if request['protocol'] not in ('tcp','udp') or any(type(request[k]) is not int or not 1 <= request[k] <= 65535 for k in ('source_port','destination_port')) or any(type(request[k]) is not bool for k in FLAGS):
        raise ValueError('Invalid session parameters')
    left, _, hs = hcl
    right, _, ps = plan
    if hs.get('iac_common_model', {}).get('source') != 'TERRAFORM_HCL' or ps.get('input_type') != 'TERRAFORM_PLAN_JSON':
        raise ValueError('Expected HCL and Plan')
    if max(len(left), len(right)) > MAX_RESOURCES:
        raise ValueError('Resource limit')
    out = {'schema':'cloudpath-direct-session-comparison-v1', 'source_authenticity':'NOT_VERIFIED',
           'live_observation':False, 'effective_policy_equivalence':'NOT_EVALUATED',
           'status':'NOT_COMPARABLE', 'reason':None, 'hcl':None, 'plan':None}
    if hs.get('analysis_restricted') is not False or ps.get('analysis_restricted') is not False:
        return {**out, 'reason':'INPUT_RESTRICTED'}
    li, ri = ({r.id:r for r in rs} for rs in (left,right))
    if len(li)!=len(left) or len(ri)!=len(right):
        raise ValueError('Duplicate address')
    sa, da = request['source_resource'], request['destination_resource']
    src,dst = _selected(li,sa),_selected(li,da)
    if src is None or dst is None or src != _selected(ri,sa) or dst != _selected(ri,da) or src[0]==dst[0]:
        return {**out, 'reason':'ENDPOINT_IDENTITY_NOT_ESTABLISHED'}
    scenario = CommunicationScenario(source_subnet=src[1],source_resource=sa,source_ip=src[0],
                destination_resource=da,destination_ip=dst[0],protocol=request['protocol'],
                source_port=request['source_port'],destination_port=request['destination_port'],
                **{k:request[k] for k in FLAGS if k not in ('complete_routing_config','assume_tracked_response')})
    try:
        x,y = (_summary(evaluate_projected_session(
                    rs, s, scenario, complete_routing_config=request['complete_routing_config'],
                    assume_tracked_response=request['assume_tracked_response']),
                include_stop_evidence=include_stop_evidence) for rs,s in ((left,hs),(right,ps)))
    except ValueError:
        return {**out, 'reason':'SESSION_PROJECTION_REJECTED'}
    status = ('DIFFERENT_PREDICTIONS' if x != y else 'INCONCLUSIVE' if x['prediction']=='UNKNOWN'
              else 'SAME_STATIC_SCENARIO_RESULT')
    return {**out, 'status':status, 'hcl':x, 'plan':y}
