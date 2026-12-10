"""Declared Terraform IPv4 egress constraints without observation or network traffic."""
from dataclasses import replace

from backend.analyzer.forwarding_analyzer import _endpoint, _ip, _net, trace_forwarding
from backend.analyzer.network_acl_analyzer import dynamic, evaluate_acl_boundary, kind, ref
from backend.analyzer.security_group_analyzer import evaluate_security_groups, members

ANALYSIS_TYPE = 'STATIC_IAC_INTERNET_EGRESS_TCP_CONSTRAINTS'
EGRESS_FLAGS = frozenset({'complete_config', 'complete_nacl_config', 'complete_routing_config',
                         'assume_tracked_response', 'assume_unmodified_default_nacl'})


def _append(rows, stage, status, reason, resource_ids=(), **evidence):
    direction = 'PREDICTED_PATH' if stage in _REQUEST_STAGES else 'CONDITIONAL_CHECK'
    mode = 'INDEPENDENT_CHECK' if any(row['status'] not in ('ALLOW_CANDIDATE', 'CONDITIONAL')
                                      for row in rows) else direction
    rows.append(dict(stage=stage, status=status, reason=reason, evaluation_mode=mode,
                     web_resource_ids=sorted(set(resource_ids)), **evidence))


_REQUEST_STAGES = {'SOURCE_ENDPOINT', 'EGRESS_SCOPE', 'SOURCE_SG_EGRESS', 'SOURCE_NACL_EGRESS',
                   'SOURCE_ROUTE', 'NAT_SUBNET_INGRESS', 'NAT_ROUTE', 'NAT_SUBNET_EGRESS',
                   'EGRESS_ROUTE_SCOPE', 'ADDRESS_MAPPING'}


def _policy(rows, stage, observation):
    ids = {observation.resource} if observation.resource else set()
    ids.update(value for item in observation.evidence for key in ('acl', 'group')
               if (value := item.get(key)) and value != 'implicit_default')
    _append(rows, stage, 'ALLOW_CANDIDATE' if observation.status == 'PASS' else observation.status,
            observation.reason, ids, policy={'evidence': list(observation.evidence),
                                             'assumptions': list(observation.assumptions)})


def _route_step(rows, stage, lookup):
    state = {'ROUTE_FOUND': 'ALLOW_CANDIDATE', 'NO_ROUTE': 'BLOCKED'}.get(lookup['status'], 'UNKNOWN')
    ids = (lookup['subnet'], lookup.get('route_table'), lookup.get('next_hop'))
    _append(rows, stage, state, lookup['reason'], (rid for rid in ids if rid), route=lookup)


def _declared_mapping(instance, subnet, nat, index, source_ip):
    if nat is None:
        declared = instance.attributes.get('associate_public_ip_address',
                                           subnet.attributes.get('map_public_ip_on_launch'))
        return declared is True and instance.attributes.get('private_ip') == source_ip, 'IGW_PUBLIC_IPV4_MAPPING'
    eip = index.get(ref(nat.attributes.get('allocation_id')))
    return (eip is not None and kind(eip) == 'aws_eip' and not dynamic(eip.attributes),
            'PUBLIC_NAT_THEN_IGW')


def analyze_declared_internet_egress(resources, identity, scenario, *, complete_routing_config,
                                     assume_tracked_response):
    """Evaluate the declared path up to IGW. Returns never establish an actual session."""
    request, response = [], []
    declared = dict(source_ip=scenario.source_ip, destination_ip=scenario.destination_ip,
                    protocol='tcp', source_port=scenario.source_port, destination_port=scenario.destination_port)
    route = dict(input_identity=identity, status='UNKNOWN', hops=[], route_lookups=[], translation=None)

    def finish():
        first = next((row for row in request if row['status'] not in ('ALLOW_CANDIDATE', 'CONDITIONAL')), None)
        reply_stop = next((row for row in response if row['status'] not in ('ALLOW_CANDIDATE', 'CONDITIONAL')), None)
        status = first['status'] if first else 'CONDITIONAL_CANDIDATE'
        return dict(analysis_type=ANALYSIS_TYPE, input_identity=identity, scenario=declared,
                    source_kind='TERRAFORM_DECLARED', live_observation=False, internet_reachability='UNKNOWN',
                    request=request, response=response, route=route, request_status=status,
                    first_request_stop=first['stage'] if first else None,
                    response_status='UNKNOWN' if response else 'NOT_EVALUATED',
                    conditional_first_response_stop=reply_stop['stage'] if reply_stop else None,
                    session_status='BLOCKED' if status == 'BLOCKED' else 'UNKNOWN',
                    limitations=['Terraform 선언 기준이며 배포 상태와 실제 인터넷 통신은 확인하지 않습니다.',
                                 '공인 IPv4 주소·NAT 포트·외부 호스트와 신규 외부 수신 연결은 평가 대상 밖입니다.'])

    index = {resource.id: resource for resource in resources}
    source = _endpoint(index, scenario.source_resource, _ip(scenario.source_ip))
    if (len(index) != len(resources) or not source or kind(source[0]) != 'aws_instance'
            or source[1].id != scenario.source_subnet
            or any(kind(r) == 'aws_network_interface_attachment' for r in resources)):
        _append(request, 'SOURCE_ENDPOINT', 'UNKNOWN', '출발 EC2의 IPv4 주소와 인터페이스 구성을 확인할 수 없습니다.')
        return finish()
    instance, subnet, vpc, _ = source
    _append(request, 'SOURCE_ENDPOINT', 'ALLOW_CANDIDATE', '선언된 EC2 사설 IPv4와 서브넷이 일치합니다.',
            (instance.id, subnet.id, vpc.id))
    dst = _ip(scenario.destination_ip)
    public_unicast = dst and dst.is_global and not (dst.is_multicast or dst.is_reserved or dst.is_loopback or dst.is_link_local)
    if not public_unicast or any(dst in net for r in resources if kind(r) in ('aws_vpc', 'aws_subnet')
                                 and (net := _net(r.attributes.get('cidr_block'))) is not None):
        _append(request, 'EGRESS_SCOPE', 'UNKNOWN', '구성 외부의 공인 단일 목적지 IPv4가 필요합니다.')
        return finish()

    def acl(rows, stage, boundary, peer, port, direction):
        observation = evaluate_acl_boundary(
            resources, boundary, vpc, peer, 6, port, direction, complete=scenario.complete_nacl_config,
            assume_default=scenario.assume_unmodified_default_nacl)
        _policy(rows, stage, observation)

    sg, _ = evaluate_security_groups(resources, scenario)
    groups, _ = members(instance)
    if any(group not in index or ref(index[group].attributes.get('vpc_id')) != vpc.id for group in groups):
        sg = replace(sg, status='UNKNOWN', reason='연결된 보안 그룹의 VPC 소속이 확인되지 않았습니다.')
    _policy(request, 'SOURCE_SG_EGRESS', sg)
    acl(request, 'SOURCE_NACL_EGRESS', subnet, dst, scenario.destination_port, 'egress')
    path = trace_forwarding(resources, scenario, complete_routing_config=complete_routing_config)
    lookups = path['route_lookups']
    route['route_lookups'] = lookups
    route['hops'] = [dict(hop, resource_id=hop['resource'],
                          stage='PUBLIC_NAT_GATEWAY' if hop['stage'] == 'NAT_GATEWAY' else hop['stage'])
                     for hop in path['hops']]
    if lookups:
        _route_step(request, 'SOURCE_ROUTE', lookups[0])
    hops = path['hops']
    nat_hops = [hop for hop in hops if hop['stage'] == 'NAT_GATEWAY']
    nat = None
    if len(nat_hops) == 1:
        nat = index[nat_hops[0]['resource']]
        nat_subnet = index[nat_hops[0]['subnet']]
        if nat_subnet.id != subnet.id:
            acl(request, 'NAT_SUBNET_INGRESS', nat_subnet, _ip(scenario.source_ip),
                scenario.destination_port, 'ingress')
            if len(lookups) > 1:
                _route_step(request, 'NAT_ROUTE', lookups[1])
            acl(request, 'NAT_SUBNET_EGRESS', nat_subnet, dst, scenario.destination_port, 'egress')

    if (path['status'] != 'PARTIAL' or hops[-1]['stage'] != 'INTERNET_GATEWAY'
            or len(nat_hops) > 1 or (nat and nat_hops[0]['subnet'] == subnet.id)):
        _append(request, 'EGRESS_ROUTE_SCOPE', 'UNKNOWN', path['reason'])
        return finish()

    route['status'] = 'EGRESS_ROUTE_CANDIDATE'
    mapping_declared, mapping_kind = _declared_mapping(instance, subnet, nat, index, scenario.source_ip)
    route['translation'] = dict(kind=mapping_kind, state='DECLARED_PUBLIC_MAPPING' if mapping_declared else 'UNKNOWN',
                                original_source_ip=scenario.source_ip, translated_public_ip=None,
                                translated_private_ip=None, translated_source_port=None)
    _append(request, 'ADDRESS_MAPPING', 'CONDITIONAL' if mapping_declared else 'UNKNOWN',
            '공인 IPv4 할당 선언을 찾았습니다. 실제 주소와 변환 상태는 확인되지 않습니다.' if mapping_declared
            else '공인 IPv4 할당 또는 Public NAT의 EIP 연결 선언을 확인할 수 없습니다.',
            (hops[-1]['resource'], nat.id if nat else instance.id))
    _append(response, 'IGW_RETURN_SCOPE', 'CONDITIONAL' if mapping_declared else 'UNKNOWN',
            '원래 요청이 허용되고 IGW에서 응답이 전달된다고 가정하는 별도 검사입니다.',
            (hops[-1]['resource'],))
    if nat:
        _append(response, 'NAT_SUBNET_INGRESS_PORT_RANGE', 'UNKNOWN',
                '실제 NAT 변환 포트와 역변환 상태가 없으므로 NAT 측 응답 ACL 판정은 미확정입니다.', (nat.id,))
    acl(response, 'SOURCE_NACL_INGRESS', subnet, dst, scenario.source_port, 'ingress')
    _append(response, 'SOURCE_SG_INGRESS', 'CONDITIONAL' if assume_tracked_response else 'UNKNOWN',
            '요청 허용 후 유효한 SG 추적 상태가 있다고 가정합니다.' if assume_tracked_response
            else '유효한 SG 추적 응답을 확인할 수 없습니다.', (instance.id,))
    return finish()
