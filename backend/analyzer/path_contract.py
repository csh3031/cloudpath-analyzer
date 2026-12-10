"""An offline request/reply description shared by existing path engines."""


_UNKNOWN = 'UNKNOWN'
_NOT_RUN = 'NOT_EVALUATED'
_CONDITIONAL = 'CONDITIONAL_CANDIDATE'
STATUS_KO = {
    'PASS': '입력 기준 통과', 'REACHABLE': '정적 경로 도달 예측',
    'BLOCKED': '입력 기준 차단', 'UNKNOWN': '근거 부족 또는 모델 범위 제한',
    'NOT_EVALUATED': '검수 전제 부족', 'NOT_APPLICABLE': '적용 대상 아님',
    'CONDITIONAL': '명시된 전제에서만 성립', 'CONDITIONAL_CANDIDATE': '조건부 경로 후보',
    'ALLOW_CANDIDATE': '허용 후보', 'INDEPENDENT_CHECK': '독립 검사',
    'CONDITIONAL_CHECK': '조건부 검사', 'PREDICTED_PATH': '정적 경로 검사',
    'EXPLICIT_DENY': '정책의 명시적 거부', 'NO_MATCHING_ALLOW': '확인된 일치 허용 없음',
    'BLOCK_CANDIDATE': '차단 후보', 'CONDITIONAL_RESPONSE_BLOCKED': '조건부 응답 차단',
    'NETWORK_PATH_BLOCKED_CANDIDATE': '네트워크 차단 후보',
    'ENDPOINT_POLICY_BLOCK_CANDIDATE': 'Endpoint 정책 차단 후보',
    'CONDITIONAL_ACCESS_CANDIDATE': '조건부 접근 후보',
}
STAGE_KO = {
    'ENDPOINT_SCOPE': '출발지와 목적지 소속',
    'SOURCE_SG_EGRESS': '출발 보안 그룹 송신',
    'SOURCE_NACL_EGRESS': '출발 서브넷 ACL 송신',
    'DESTINATION_SG_INGRESS': '도착 보안 그룹 수신',
    'DESTINATION_NACL_INGRESS': '도착 서브넷 ACL 수신',
    'SG_EGRESS': '보안 그룹 송신', 'SG_INGRESS': '보안 그룹 수신',
    'NACL_EGRESS': '서브넷 ACL 송신', 'NACL_INGRESS': '서브넷 ACL 수신',
    'ROUTE_LOOKUP': '라우팅 테이블', 'LOCAL_ROUTE': 'VPC 내부 경로',
    'PEERING_ROUTE': 'VPC 피어링 라우트', 'PEERING_SCOPE': 'VPC 피어링 지원 범위',
    'MIDDLEBOX_SG_INGRESS': '장비 보안 그룹 수신',
    'MIDDLEBOX_SG_EGRESS': '장비 보안 그룹 송신',
    'MIDDLEBOX_NACL_INGRESS': '장비 서브넷 ACL 수신',
    'MIDDLEBOX_NACL_EGRESS': '장비 서브넷 ACL 송신',
    'FORWARDING': '전달 경로', 'RETURN_PREREQUISITES': '응답 시나리오 전제',
    'SOURCE_NETWORK_POLICY_EGRESS': '출발 Pod의 NetworkPolicy 송신',
    'DESTINATION_NETWORK_POLICY_INGRESS': '도착 Pod의 NetworkPolicy 수신',
    'ECS_BINDING': 'ECS 태스크 연결 근거',
    'EVIDENCE_TIME_WINDOW': '수집 시각 범위',
    'FRONTEND': '클라이언트 ↔ 로드밸런서',
    'BACKEND': '로드밸런서 ↔ 태스크',
    'RDS': '태스크 ↔ RDS',
}


def _checks(rows):
    """The original finding and reason codes are preserved for correlation."""
    checks = []
    for row in rows:
        check = {key: row[key] for key in ('id', 'stage', 'status', 'evaluation_mode', 'resource',
                                         'reason', 'finding_id', 'eni_id', 'subnet_id',
                                         'transit_gateway_id', 'route_table_id',
                                         'policy_destination_port') if key in row}
        evidence = row.get('evidence')
        for key in ('acl_id', 'group_id', 'rule_number'):
            if key in row:
                check[key] = row[key]
            elif isinstance(evidence, dict) and key in evidence:
                check[key] = evidence[key]
        if 'middlebox_continuation' in row:
            extra = row['middlebox_continuation']
            following = extra.get('next_route') or {}
            check['middlebox_continuation'] = {
                **{k: extra[k] for k in ('status', 'reason', 'evaluation_mode', 'target_type', 'target_id', 'forwarding_status')},
                'next_route': {k: following[k] for k in ('status', 'reason', 'route_table_id') if k in following},
            }
            if 'subsequent_middleboxes' in extra:
                check['middlebox_continuation']['subsequent_middleboxes'] = [
                    _checks([{'middlebox_continuation': item}])[0]['middlebox_continuation']
                    for item in extra['subsequent_middleboxes']
                ]
            if 'chain_stop' in extra:
                check['middlebox_continuation']['chain_stop'] = extra['chain_stop']
            if 'tracked_return' in extra:
                check['middlebox_continuation']['tracked_return'] = extra['tracked_return']
            if 'port_translation' in extra:
                check['middlebox_continuation']['port_translation'] = extra['port_translation']
            if 'policy_checks' in extra:
                check['middlebox_continuation']['policy_checks'] = [
                    {k: policy[k] for k in ('stage', 'status', 'reason', 'group_id', 'acl_id', 'rule_number')
                     if k in policy} for policy in extra['policy_checks']
                ]
            if 'forwarding_evidence' in extra:
                check['middlebox_continuation']['forwarding_evidence'] = extra['forwarding_evidence']
        checks.append(check)
    return checks


def _direction(status, steps=(), stop=None):
    return {'status': status, 'first_stop': stop, 'checks': _checks(steps)}


def _standard(result):
    if 'session_trace' in result:
        trace = result['session_trace']
        phases = []
        for key in ('request', 'response'):
            phase = trace[key]
            # The existing direct trace records the first hard blocker only.
            # Find the first unresolved predicted check without promoting any
            # subsequent independent block.
            stop = next((r['id'] for r in phase['steps']
                         if r['evaluation_mode'] in ('PREDICTED_PATH', 'CONDITIONAL')
                         and r['status'] in ('BLOCKED', _UNKNOWN)), None)
            phases.append(_direction(phase['status'], phase['steps'], stop))
        return {'request': phases[0], 'response': phases[1], 'response_conditional': trace['response']['conditional']}
    if isinstance(result.get('request'), dict) and 'trace' in result['request']:
        findings = {row['id']: row for row in result['findings']}
        return {
            **{key: _direction(result[key]['status'], [findings[i] for i in result[key]['trace']],
                               result[key].get('stopped_at')) for key in ('request', 'response')},
            'response_conditional': True,
        }
    return {
        'request': _direction(result.get('request_status', _NOT_RUN), result.get('request', ()),
                              result.get('first_request_stop')),
        'response': _direction(result.get('response_status', _NOT_RUN), result.get('response', ()),
                               result.get('conditional_first_response_stop')),
        'response_conditional': True,
    }


def _segment(label, result):
    return {'label': label, **_standard(result)}


def _ecs_rds_segments(front, target, database):
    return [_segment('FRONTEND', front['frontend'] or {}),
            _segment('BACKEND', target.get('backend') or {}),
            _segment('RDS', database)]


def _ordered(legs, direction, active):
    status = _CONDITIONAL if active else _NOT_RUN
    first = None
    steps = []
    for segment in legs:
        label = segment['label']
        verdict = segment[direction]['status']
        steps.append({'stage': label, 'status': verdict,
                      'evaluation_mode': ('CONDITIONAL_CHECK' if direction == 'response' else 'PREDICTED_PATH')
                      if active else 'INDEPENDENT_CHECK'})
        if active and verdict != _CONDITIONAL:
            first = label
            status = 'BLOCKED' if verdict == 'BLOCKED' else _UNKNOWN
            active = False
    return _direction(status, steps, first)


def compose_ecs_rds_path(front, database, time_window_ok, *, time_reason=None):
    """Bind the selected ECS task to the listener path and the separate DB tuple."""
    source = database['source_endpoint']
    source_ep = source.get('endpoint')
    task = source['task_id']
    matching = [row for row in front['targets']
                if isinstance(row['task_arn'], str) and row['task_arn'].rsplit('/', 1)[-1] == task]
    target = matching[0] if len(matching) == 1 else {}
    binding = bool(source_ep and source_ep == target.get('endpoint') and
                   front['input_identity'] == database['input_identity'] and
                   front['service_correlation']['ecs_input_identity'] == source['ecs_input_identity'])
    bound = binding and time_window_ok
    legs = _ecs_rds_segments(front, target, database)
    request = _ordered(legs, 'request', bound)
    response = _ordered(list(reversed(legs)), 'response', request['status'] == _CONDITIONAL)
    if not bound:
        request['status'] = _UNKNOWN
        request['first_stop'] = 'ECS_BINDING' if not binding else (time_reason or 'EVIDENCE_TIME_WINDOW')
    return {
        'analysis_type': 'STATIC_AWS_ELB_ECS_RDS_CONDITIONAL',
        'input_identity': front['input_identity'], 'live_observation': False,
        'binding_status': 'CORRELATED_TASK_ENI' if bound else _UNKNOWN,
        'request': request, 'response': response, 'response_conditional': True, 'segments': legs,
        'target_selection': 'USER_SELECTED_TASK_CONDITIONAL',
        'session_status': _UNKNOWN,
        'authentication_status': database['authentication_status'],
        'application_status': _NOT_RUN,
        'limitations': [
            '선택한 ECS 태스크가 요청을 수신하고 RDS 연결을 별도로 시작한다는 조건입니다.',
            '로드밸런서의 실제 대상 선택, 애플리케이션 처리, TLS, DB 인증은 별도 증거가 필요합니다.',
        ],
    }


def describe_ecs_rds_without_database(front, target, *, registered):
    """Preserve the known legs when a registered task has no usable DB evidence."""
    legs = _ecs_rds_segments(front, target, {})
    request = _ordered(legs, 'request', registered)
    if not registered:
        request.update(status=_UNKNOWN, first_stop='ECS_BINDING')
    return {
        'request': request,
        'response': _ordered(list(reversed(legs)), 'response', False),
        'segments': legs,
        'binding_status': _UNKNOWN,
        'response_conditional': True,
    }


def describe_path(mode, result):
    """Normalize modeled legs without making extra forwarding or authorization claims."""
    if mode == 'ecs_rds':
        phases = {k: result[k] for k in ('request', 'response', 'response_conditional')}
        branches = result['segments']
    elif mode == 'ecs_rds_targets':
        phases = _standard(result['frontend'] or {})
        branches = result['branches']
    elif mode == 'iac_egress':
        phases, branches = _standard(result), []
        for direction in ('request', 'response'):
            for check, raw in zip(phases[direction]['checks'], result[direction], strict=True):
                check['resource_ids'] = raw['web_resource_ids']
    elif mode == 's3':
        network = (result['components']['network'] or {}).get('network') or {}
        phases, branches = _standard(network), []
    elif mode in ('ecs_path_alb', 'ecs_path_nlb'):
        phases = _standard(result['frontend'] or {})
        branches = [{'label': row['task_arn'], **_standard(row['backend'] or {}),
                     'health_check': _standard(row['health_check'] or {}),
                     'composition_status': row['composition_status']} for row in result['targets']]
    elif mode == 'eks_service_session':
        phases = _standard({})
        branches = [{'label': row['pod_name'], **_standard(row['backend_check'] or {}),
                     'translation_status': row['translation_status'],
                     'request_tuple': row['request_tuple'],
                     'conditional_reply_tuple': row['conditional_reply_tuple'],
                     'reason': row['reason'],
                     'assumptions': row.get('assumptions', []),
                     'path_kind': (row['backend_check'] or {}).get('path_kind')}
                    for row in result['branches']]
    else:
        phases, branches = _standard(result), []
    return {
        'schema': 'cloudpath-path-evidence-v1', **phases, 'branches': branches,
        'connectivity_status': result.get('predicted_connectivity', result.get('network_status',
                                     result.get('session_status', result.get('internet_reachability', _UNKNOWN)))),
        'authorization_status': result.get('authorization_status', _NOT_RUN),
        'authentication_status': result.get('authentication_status', _NOT_RUN),
        'application_status': _NOT_RUN, 'live_observation': False,
        'engine_status': result.get('status', result.get('integrated_status')),
        'reason': result.get('reason', result.get('evidence_reason')),
        'assumptions': result.get('response_assumptions', ()),
        'limitations': result.get('limitations', ()),
        'independent_findings': result.get('independent_findings', ()) if mode != 'aws_direct' else [
            {**_checks([row])[0], 'layer': row['stage'], 'direction': row['direction']}
            for row in result.get('findings', ())
            if row.get('evaluation_mode') == 'INDEPENDENT_CHECK'
        ],
    }
