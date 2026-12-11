"""Select a Packet Trace evidence form from bounded IPv4 configuration facts."""

from backend.analyzer.forwarding_analyzer import _route_uncertainty
from backend.analyzer.network_graph_analyzer import TARGET_KEYS
from backend.analyzer.routing_analyzer import _analyze_route, get_reference
from backend.iac.managed_services import hcl_scope_restricted
from backend.iac.resource_address import resource_kind


FIELDS = {'source', 'destination', 'protocol', 'source_port', 'destination_port', 'input_identity'}
ROUTE_TYPES = {
    'vpc_peering_connection_id': 'aws_vpc_peering_connection',
    'transit_gateway_id': 'aws_ec2_transit_gateway',
}
MODES = {'aws_vpc_peering_connection': 'peering', 'aws_ec2_transit_gateway': 'tgw'}


def _cross_vpc_target(route, resources):
    targets = [field for field in (*TARGET_KEYS, 'core_network_arn') if route.get(field) is not None]
    if len(targets) != 1 or targets[0] not in ROUTE_TYPES or route.get('observed_state') not in (None, 'active'):
        return None, '지원되는 단일 교차 VPC 라우트 대상을 확인하지 못했습니다.'
    reference = get_reference(route[targets[0]], 'id')
    target = next((resource for resource in resources if resource.id == reference), None)
    if target is None or target.provider != 'aws' or resource_kind(reference) != ROUTE_TYPES[targets[0]]:
        return None, '교차 VPC 대상의 선언과 유형을 확인하지 못했습니다.'
    if hcl_scope_restricted(target.attributes):
        return None, '교차 VPC 대상의 선언 범위가 미확정입니다.'
    return reference, None


def _peering_matches(services, target, vpcs):
    row = next((row for row in services.get('resources', ()) if row['address'] == target), None)
    if row is None:
        return False
    sides = {
        relation['path']: relation['targets'][0] for relation in row['relationships']
        if relation['path'] in ('vpc_id', 'peer_vpc_id') and len(relation['targets']) == 1
    }
    return len(sides) == 2 and set(sides.values()) == vpcs


def select_trace_path(app, data):
    """Prepare form fields without running a network or policy verdict."""
    if not isinstance(data, dict) or set(data) != FIELDS or data['input_identity'] != app.identity:
        raise ValueError('Invalid or stale path selection')
    if any(type(data[key]) is not int or not 0 <= data[key] < len(app.endpoints)
           for key in ('source', 'destination')):
        raise ValueError('Invalid path endpoint')
    if data['protocol'] not in ('tcp', 'udp') or any(
        type(data[key]) is not int or not 1 <= data[key] <= 65535
        for key in ('source_port', 'destination_port')
    ):
        raise ValueError('Invalid protocol or port')
    source = app.endpoints[data['source']]
    destination = app.endpoints[data['destination']]
    if source['resource'] == destination['resource'] or source['vpc'] == destination['vpc']:
        raise ValueError('Distinct cross-VPC endpoints required')

    result = {'input_identity': app.identity, 'selection': data, 'mode': None}
    if source['ip'] == destination['ip']:
        return {**result, 'reason': '양쪽 주소가 같습니다. VPC와 주소의 대응을 확인한 뒤 분석 종류를 선택하세요.'}
    if data['protocol'] != 'tcp':
        return {**result, 'reason': '교차 VPC 통합 분석은 TCP를 지원합니다. 프로토콜을 확인하세요.'}
    common = app.snapshot.get('iac_common_model', {})
    if (common.get('source') not in ('TERRAFORM_HCL', 'TERRAFORM_PLAN_JSON')
        or any(call['status'] != 'EXPANDED_TOPOLOGY_CANDIDATE' for call in app.snapshot.get('module_calls', ()))
        or _route_uncertainty(app.resources)):
        return {**result, 'reason': '입력에서 적용 경로를 결정할 근거가 충분하지 않습니다. 분석 종류를 선택하세요.'}

    routes = [
        _analyze_route(app.resources, source['subnet'], destination['ip'], _cross_vpc_target),
        _analyze_route(app.resources, destination['subnet'], source['ip'], _cross_vpc_target),
    ]
    if any(route['status'] != 'ROUTE_FOUND' for route in routes) or routes[0]['next_hop'] != routes[1]['next_hop']:
        return {**result, 'reason': '요청·응답에 공통으로 적용되는 단일 피어링 또는 TGW를 확인하지 못했습니다. 분석 종류를 선택하세요.'}
    target = routes[0]['next_hop']
    mode = MODES[resource_kind(target)]
    if mode == 'peering' and not _peering_matches(
        common.get('managed_services', {}), target, {source['vpc'], destination['vpc']}
    ):
        return {**result, 'reason': '피어링 양쪽 VPC가 선택한 엔드포인트의 VPC와 일치하는지 확인할 수 없습니다. 분석 종류를 선택하세요.'}

    return {
        **result,
        'mode': mode,
        'target': target,
        'params': {
            'source_ip': source['ip'], 'destination_ip': destination['ip'],
            'source_port': data['source_port'], 'destination_port': data['destination_port'],
            'protocol': data['protocol'],
        },
    }
