"""Local H3/H4 path workspace. Reuse existing validated offline adapters."""

from hashlib import sha256
from backend.iac.workspace_exports import KINDS, analyze_exports

from backend.analyzer.path_contract import STAGE_KO, STATUS_KO, compose_ecs_rds_path, describe_path
from backend.aws.cross_vpc_web import OPTIONAL_FILES as CROSS_VPC_OPTIONAL_FILES
from backend.aws.ecs_rds_targets_evidence import compose_ecs_rds_targets, ecs_rds_time_reason
from backend.aws.peering_evidence import _timestamp
from backend.aws.peering_web import analyze_peering_upload
from backend.aws.tgw_evidence import MAX_GATEWAYS
from backend.aws.rds_web import MODES as RDS_MODES, analyze_rds_upload
from backend.aws.runtime_path_evidence import correlate_runtime_path
from backend.aws.s3_web import SIDECARS, SOURCE as S3_SOURCES, analyze_s3_upload
from backend.aws.tgw_web import PRIVATE_NAT_FILE, analyze_tgw_upload
from backend.aws.vpc_endpoint_web import MODES as ENDPOINT_MODES, analyze_endpoint_upload
from backend.aws.workload_web import MODES as WORKLOAD_MODES, analyze_workload_upload
from backend.iac.internet_egress import EGRESS_FLAGS
from backend.iac.plan_adapter import _read
from backend.iac.prediction_domain import evaluate_domain
from backend.iac.prediction_joint import REQUEST_LAYERS, RESPONSE_LAYERS, evaluate_joint_policy
from backend.iac.prediction_plan_policy import evaluate_hcl_joint_policy, evaluate_plan_joint_policy
from backend.iac.prediction_policy import evaluate_policy
from backend.iac.prediction_session import evaluate_hypothetical_session
from backend.iac.session_projection import FLAGS
from backend.iac.upload_snapshot import MAX_BYTES, read_zip_upload, validate_files

PRESET_SCHEMA = 'cloudpath-path-scenario-v1'
_DIRECT = ('source', 'destination', 'protocol', 'source_port', 'destination_port')
_CIDRS = ('resource', 'standard_aws_reservations', 'excluded_ipv4', 'cidrs')
_HYPOTHETICAL = ('source_resource', 'destination_resource', 'protocol', 'source_port', 'destination_port',
                 'source_ipv4', 'destination_ipv4', 'standard_aws_reservations', 'approved', *FLAGS)
_SEPARATE_LABELS = {'hcl': 'Terraform 선언', 'plan': 'Terraform 계획', 'inventory': '제공 AWS 인벤토리'}
_REENTER = {'host', 'path', 'sg', 'nacl', 'route'}
_INPUT_MODES = {'iac_direct', 'iac_egress', 'aws_direct', 'aws_egress', 'domain', 'policy', 'joint_policy', 'joint_plan_policy', 'joint_hcl_policy',
                'hypothetical', 'hypothetical_plan'}
_NAT_RUNTIME = '실제 전달·애플리케이션 성공에는 별도의 실측이 필요합니다.'
_ELB_MODES = {'ecs_path_alb', 'ecs_path_nlb'}
_JOINT_FILE = 'directional_policy'
_JOINT_MAX_BYTES = 512 * 1024
_ATTACHED_POLICY_PARAMS = ('source_resource', 'destination_resource', *_DIRECT[2:], 'standard_aws_reservations',
                           'assume_tracked_response', 'approved', 'source_excluded_ipv4', 'destination_excluded_ipv4')
_ATTACHED_POLICY_MODES = {'joint_plan_policy','joint_hcl_policy'}
# Canonical output of the independent Collector's fixed synthetic preflight.
# Workspace compares bytes by fingerprint without parsing ZIP members.
_MOCK_AUDIT_SHA256 = '13c47a4cd843ebfef030fb04bae62af0a15b76a0d2fb19e53815c98e240b4494'
_MOCK_AUDIT_LIMIT = 512 * 1024


def _mode(label, params, files=(), optional=()):
    return {'label': label, 'required_files': list(files), 'optional_files': list(optional), 'params': list(params)}


MODES = {
    'iac_direct': _mode('IaC 직접 TCP/UDP', (*_DIRECT, *FLAGS)),
    'iac_egress': _mode('Terraform 인터넷 방향 TCP',
                        ('source', 'destination_ip', 'protocol', 'source_port', 'destination_port',
                         *sorted(EGRESS_FLAGS))),
    'aws_direct': _mode('AWS 직접 TCP', _DIRECT, optional=('runtime_evidence',)),
    'aws_egress': _mode('AWS 인터넷 송신 경로', ('source', 'destination_ip', 'protocol', 'source_port', 'destination_port'),
                        optional=('nat_return',)),
    'domain': _mode('미할당 주소의 IPv4 후보', _CIDRS),
    'policy': _mode('IPv4 후보의 조건부 정책 비교', (*_CIDRS, 'protocol', 'port', 'sg', 'nacl', 'route')),
    'joint_policy': _mode('IPv4 후보 쌍의 요청·응답 정책', ('source_resource', 'destination_resource',
                         *_DIRECT[2:], 'standard_aws_reservations', 'assume_tracked_response'), (_JOINT_FILE,)),
    'joint_plan_policy': _mode('Terraform Plan 연결 정책의 IPv4 후보 쌍', _ATTACHED_POLICY_PARAMS, ('plan_file',)),
    'joint_hcl_policy': _mode('HCL 선언 연결 정책의 IPv4 후보 쌍', _ATTACHED_POLICY_PARAMS),
    'hypothetical': _mode('명시적 가상 IPv4 요청·응답', _HYPOTHETICAL),
    'hypothetical_plan': _mode('Terraform Plan 가상 IPv4 요청·응답', _HYPOTHETICAL, ('plan_file',)),
    'peering': _mode('VPC Peering TCP', ('source_ip', 'destination_ip', 'source_port', 'destination_port', 'protocol'),
                     ('source_file', 'destination_file', 'peering_file'), CROSS_VPC_OPTIONAL_FILES),
    'tgw': _mode('Transit Gateway TCP · 단일 TGW 또는 피어링', ('source_ip', 'destination_ip', 'source_port', 'destination_port', 'protocol'),
                 ('source_file', 'destination_file', 'tgw_file'), (*CROSS_VPC_OPTIONAL_FILES,PRIVATE_NAT_FILE,'middlebox')),
}
_WORKLOAD_LABELS = {'ecs_session': 'ECS 태스크 간 TCP', 'eks_session': 'EKS Pod 간 TCP',
                    'eks_service_session': 'EKS Service DNAT와 백엔드',
                    'ecs_path_alb': 'ALB → ECS 태스크', 'ecs_path_nlb': 'NLB → ECS 태스크'}
for key, label in _WORKLOAD_LABELS.items():
    _, files, params, keyword_files, keyword_params, optional = WORKLOAD_MODES[key]
    scope = ('external_client',) if key in _ELB_MODES else ()
    MODES[key] = _mode(label, (*params, *keyword_params, *scope), (*files, *keyword_files), optional)

_BRIDGE_FIELDS = ('identifier', 'task_id', 'rds_source_port', 'endpoint_kind')
_TARGET_BRIDGE_FIELDS = ('identifier','endpoint_kind')
for kind in ('alb', 'nlb'):
    lb = MODES[f'ecs_path_{kind}']
    MODES[f'ecs_rds_{kind}'] = _mode(
        f'{kind.upper()} → ECS → RDS', (*lb['params'], *_BRIDGE_FIELDS),
        (*lb['required_files'], 'rds', 'observation'), lb['optional_files'])
    MODES[f'ecs_rds_targets_{kind}'] = _mode(
        f'{kind.upper()} → 여러 ECS 대상 → RDS', (*lb['params'], *_TARGET_BRIDGE_FIELDS),
        (*lb['required_files'], 'rds', 'database_targets'), lb['optional_files'])
for mode in ('ec2', 'ecs', 'eks'):
    for key, modes, label in (
            (f'rds_session_{mode}', RDS_MODES, 'RDS'),
            (f'interface_session_{mode}', ENDPOINT_MODES, 'Interface Endpoint'),
            (f'gateway_session_{mode}', ENDPOINT_MODES, 'Gateway Endpoint')):
        lookup = key.removeprefix('rds_') if modes is RDS_MODES else key.replace('_session_', '_')
        if lookup in modes:
            required, optional, params = modes[lookup]
            MODES[key] = _mode(f'{mode.upper()} → {label}', params, required, optional)
    fields, roles = S3_SOURCES[mode]
    MODES[f's3_{mode}'] = _mode(
        f'{mode.upper()} → Endpoint → S3 인가',
        ('endpoint_id', 'endpoint_type', 'source_port', *fields),
        ('authorization', 'inventory', 'endpoints', *roles),
        (*SIDECARS, 'observation', 'binding', 'prefix_lists'))
MODES['s3_policy'] = _mode('S3 정책 계층', (), ('authorization',), SIDECARS)
MODES['collector_mock_audit'] = _mode('Collector 모의 감사 ZIP 대조', (), ('audit_archive',))


TEXT_KO = {
    **STATUS_KO, **STAGE_KO,
    'SAME_SUBNET_NORMAL_LOCAL_CONFIGURATION_UNCONFIRMED': '같은 서브넷의 직접 전달 전제가 확인되지 않았습니다. 선택 경로의 중간장비·라우트 상태·전파 근거를 확인하세요.',
    'SAME_SUBNET_DIRECT_SCOPE_UNCONFIRMED': '같은 서브넷의 주소·ENI·소속 근거가 부족합니다.',
    'CONDITIONAL_SAME_SUBNET_DIRECT_DELIVERY': '정상적인 로컬 구성의 직접 전달 후보입니다. 호스트 전달은 별도 확인이 필요합니다.',
    'DIRECT_SAME_SUBNET_NO_NACL_BOUNDARY': '직접 같은 서브넷 전달은 서브넷 ACL 경계를 통과하지 않습니다.',
    'ENDPOINT_OR_SCOPE_UNCONFIRMED': '해당 방향의 엔드포인트 또는 전달 전제가 확인되지 않아 정책을 확정하지 않았습니다.',
    'ECS_SCOPE': 'ECS 태스크의 전달 전제',
    'EKS_SCOPE': 'EKS Pod의 전달 전제',
    'ENDPOINT_SCOPE_SUPPORTED': '해당 방향의 엔드포인트 소속 근거를 확인했습니다.',
    'SELECTED_ROUTE_TARGET_OUT_OF_SCOPE': '선택 라우트의 대상은 직접 로컬 전달 범위가 아닙니다. 중간장비의 실제 전달 근거가 필요합니다.',
    'ROUTE_PROPAGATION_NOT_IN_SCOPE': '전파 라우트의 실제 선택 근거가 부족합니다.',
    'SELECTED_ROUTE_BLACKHOLE': '선택된 라우트가 blackhole 상태입니다.',
    'MATCHING_ACL_RULE': '서브넷 ACL에서 일치하는 규칙을 확인했습니다.',
    'ACL_DEFAULT_DENY': '일치하는 ACL 규칙이 없어 기본 거부가 적용됐습니다.',
    'ACL_ASSOCIATION_MISSING_OR_AMBIGUOUS': '서브넷에 연결된 ACL을 하나로 확인할 수 없습니다.',
    'MATCHING_IPV4_SG_RULE': '주소와 포트에 일치하는 보안 그룹 허용 규칙을 확인했습니다.',
    'OBSERVED_ACTIVE_DIRECT_PEER_ROUTE': '제출된 라우팅 표에서 활성 피어링 경로를 확인했습니다.',
    'REQUIRES_ESTABLISHED_TRACKED_REQUEST': '요청 전달과 유효한 연결 추적이 전제입니다.',
    'NO_MATCHING_SG_ALLOW': '제출된 보안 그룹 규칙에서 일치하는 허용을 찾지 못했습니다.',
    'SG_RULE_UNRESOLVED': '보안 그룹 규칙의 일치 여부를 확인할 근거가 부족합니다.',
    'RUNTIME_PATH_BINDING_MISMATCH': '첨부 근거의 인벤토리 지문, ENI 또는 TCP 주소·포트가 다릅니다.',
    'RUNTIME_PATH_CAPTURE_WINDOW_EXCEEDED': '첨부 근거와 인벤토리의 시각 차이가 5분을 초과합니다.',
    'RUNTIME_PATH_CLAIMS_BOUND': '첨부 근거가 선택한 인벤토리와 TCP 요청에 연결됐습니다.',
    'RUNTIME_DNS_TTL_OR_OUTCOME_UNCONFIRMED': 'DNS 응답 또는 TTL이 확인되지 않았습니다.',
    'RUNTIME_DNS_NO_IPV4_ANSWER': '제출 근거에 IPv4 응답이 없습니다.',
    'RUNTIME_DNS_DESTINATION_MISMATCH': '제출한 DNS 응답에 선택한 목적지 IPv4가 없습니다.',
    'RUNTIME_DNS_DESTINATION_INCLUDED': '제출한 DNS 응답에 선택한 목적지 IPv4가 포함됩니다.',
    'RUNTIME_TLS_REPORTED_REJECTION': '첨부 결과에 TLS 연결 거부가 기록됐습니다.',
    'RUNTIME_TLS_VERIFICATION_UNCONFIRMED': '인증서 검증 완료 여부를 확인할 수 없습니다.',
    'RUNTIME_TLS_VERIFIED_HANDSHAKE_REPORTED': '첨부 결과에 인증서를 확인한 TLS 연결이 기록됐습니다.',
    'RUNTIME_LISTENER_BOUND_REPORTED': '첨부 근거에 목적지 리스너가 기록됐습니다.',
    'RUNTIME_LISTENER_ABSENT_REPORTED': '첨부 근거에 목적지 리스너가 없는 것으로 기록됐습니다.',
    'RUNTIME_HOST_ALLOW_REPORTED': '첨부 근거에 호스트 방화벽 허용이 기록됐습니다.',
    'RUNTIME_HOST_DENY_REPORTED': '첨부 근거에 호스트 방화벽 차단이 기록됐습니다.',
    'RUNTIME_HOST_CLAIM_UNCONFIRMED': '호스트 설정 근거가 아직 확인되지 않았습니다.',
    'RUNTIME_HTTP_RESPONSE_UNCONFIRMED': 'HTTP 응답 상태 근거가 없습니다.',
    'RUNTIME_HTTP_STATUS_REPORTED': '첨부 근거에 HTTP 응답 상태가 기록됐습니다.',
    'RUNTIME_EVIDENCE_NOT_SUPPLIED': '해당 확인 항목의 증거가 제출되지 않았습니다.',
    'REPORTED_MATCH': '제출 근거 일치',
    'REPORTED_ISSUE': '제출 근거에 문제 기록',
    'REPORTED_HTTP_RESPONSE': '제출된 HTTP 응답',
    'RDS_TARGET_EVIDENCE_MISSING': '이 ECS 대상에 연결된 RDS 접속 근거가 제출되지 않았습니다.',
    'ECS_TARGET_NOT_REGISTERED': '제출된 ECS 대상의 로드밸런서 등록을 확인할 수 없습니다.',
    'ECS_TARGET_REGISTRATION_UNCONFIRMED': '등록 주소와 ECS 태스크 또는 ENI를 연결할 수 없습니다.',
    'ECS_RDS_TARGETS_INPUT_MISMATCH': '대상 묶음의 인벤토리·ECS·RDS 지문이 일치하지 않습니다.',
    'RDS_DNS_TIME_SCOPE_UNCONFIRMED': 'RDS DNS 응답이 비교 시각에 유효한지 확인할 수 없습니다.',
    'ECS_RDS_TARGET_EVIDENCE_CORRELATED': '같은 ECS 태스크의 로드밸런서 및 RDS 근거를 연결했습니다.',
    'ECS_RDS_TARGETS_NO_RUNTIME_SELECTION': '등록 대상의 조건부 경로를 계산했습니다. 실제 대상 선택은 별도 근거가 필요합니다.',
    'RDS_TARGET_OBSERVATION_INVALID': '이 대상의 RDS 근거 형식을 확인하세요.',
    'PRIVATE_NAT_HYPOTHESIS_BINDING_MISMATCH': '사설 NAT 가정과 세 원본 지문 또는 요청 주소·포트가 다릅니다.',
    'PRIVATE_NAT_HYPOTHESIS_ASSUMPTIONS_INCOMPLETE': '사설 NAT 변환·반환 가정이 모두 승인되지 않았습니다.',
    'PRIVATE_NAT_MAPPING_UNCONFIRMED': '단일 사설 NAT의 주소·ENI를 확인할 수 없습니다.',
    'MATCHED_PRIVATE_NAT_CONFIGURATION': '사설 NAT 주소와 명시한 가정이 제출한 원본에 연결됐습니다.',
    'PRIVATE_NAT_ATTACHMENT_SUBNET_NOT_DISTINCT': '출발지, 사설 NAT, TGW 부착의 별도 서브넷 근거가 필요합니다.',
    'PRIVATE_NAT_ROUTE_TARGET_UNCONFIRMED': '사설 NAT 경로에 필요한 다음 대상을 확인할 수 없습니다.',
    'PRIVATE_NAT_SNAT_PORT_ASSUMED': '사설 NAT 출발지 주소·포트 변환 가정',
    'PRIVATE_NAT_REPLY_STATE_ASSUMED': '사설 NAT의 응답 역변환 상태 가정',
    'PRIVATE_NAT_CLIENT_SG_EGRESS': '원래 출발지 보안 그룹 송신',
    'PRIVATE_NAT_CLIENT_NACL_EGRESS': '원래 출발지 서브넷 ACL 송신',
    'PRIVATE_NAT_CLIENT_ROUTE': '출발지에서 사설 NAT로 전달',
    'PRIVATE_NAT_SUBNET_INGRESS': '사설 NAT 서브넷 ACL 수신',
    'PRIVATE_NAT_SNAT': '사설 NAT 출발지 변환',
    'PRIVATE_NAT_REVERSE_MAPPING': '사설 NAT 응답 역변환',
    'PRIVATE_NAT_CLIENT_RETURN_ROUTE': '사설 NAT에서 원래 출발지로 반환',
    'PRIVATE_NAT_CLIENT_EGRESS': '사설 NAT 서브넷 ACL 송신',
    'PRIVATE_NAT_CLIENT_INGRESS': '원래 출발지 서브넷 ACL 수신',
    'PRIVATE_NAT_CLIENT_SG_INGRESS': '원래 출발지 보안 그룹 응답',
    **{f'TGW_ROUTE_HOP_{i}': f'Transit Gateway {i}번째 라우트 검사' for i in range(1, MAX_GATEWAYS+1)},
    'TGW_SCOPE': 'Transit Gateway 부착 및 주소 범위',
    'SOURCE_VPC_ROUTE': '출발 VPC 라우트 선택',
    'TGW_ROUTE': 'Transit Gateway 라우트 선택',
    'DESTINATION_ATTACHMENT_LOCAL_ROUTE': '목적지 TGW 부착 서브넷 라우트 선택',
    'SOURCE_ATTACHMENT_NACL_INGRESS': '출발 TGW 부착 서브넷 ACL 수신',
    'DESTINATION_ATTACHMENT_NACL_EGRESS': '목적지 TGW 부착 서브넷 ACL 송신',
    'SOURCE_WORKLOAD_NACL_EGRESS': '출발 워크로드 서브넷 ACL 송신',
    'DESTINATION_WORKLOAD_NACL_INGRESS': '목적지 워크로드 서브넷 ACL 수신',
    'TGW_SAME_SUBNET_NACL_APPLICABILITY_UNCONFIRMED': '목적지 부착에서 직접 전달이 미확정되어 서브넷 ACL 경계 비적용도 확정할 수 없습니다.',
    'TGW_SAME_SUBNET_DESTINATION_NACL_NOT_EVALUATED': '목적지 TGW 부착과 워크로드가 같은 서브넷인 제한된 모델입니다.',
    'SOURCE_ROUTE_NOT_SELECTED_TGW': '출발지 라우트의 선택 대상이 제출한 TGW와 다릅니다. 중간장비 경유 및 전달 근거를 확인하세요.',
    'TGW_ROUTE_NOT_DESTINATION_ATTACHMENT': 'TGW 라우트가 목적지 부착을 선택하지 않습니다. 다른 부착의 경유 근거가 필요합니다.',
    'DESTINATION_ATTACHMENT_LOCAL_ROUTE_NOT_CONFIRMED': '목적지 부착 서브넷에서 직접 local 전달이 확인되지 않습니다. 중간장비 경로를 별도로 확인하세요.',
    'MIDDLEBOX_TARGET_UNCONFIRMED': '선택한 중간장비의 소속 및 주소 근거가 확인되지 않습니다.',
    'MIDDLEBOX_ENDPOINT_FORWARDING_UNCONFIRMED': 'Endpoint 내부 전달 근거가 확인되지 않습니다.',
    'MIDDLEBOX_FORWARDING_EVIDENCE_REQUIRED': '중간장비 이후 라우트는 독립 검사입니다. 장비 내부 전달 근거는 별도로 필요합니다.',
    'MIDDLEBOX_EVIDENCE_BINDING_MISMATCH': '장비 근거와 원본 입력 지문 또는 요청 조건이 다릅니다.',
    'MIDDLEBOX_EVIDENCE_MISSING': '이 방향과 라우팅 단계의 장비 근거가 없습니다.',
    'MIDDLEBOX_EVIDENCE_CONFLICT': '장비 식별자 또는 제출한 검사 결과가 서로 충돌합니다.',
    'MIDDLEBOX_EVIDENCE_INCOMPLETE': '출발지·목적지 검사, OS 전달, 호스트 정책의 근거 일부가 미확정입니다.',
    'MIDDLEBOX_ASSERTION_BLOCKED': '제출한 장비 설정에 따라 이 흐름의 전달이 차단될 수 있습니다.',
    'MIDDLEBOX_ASSERTION_CONDITIONAL': '제출한 설정에서 장비 전달 조건을 충족합니다. 경로 도달 여부는 미확정입니다.',
    'MIDDLEBOX_TRANSLATION_PATH_UNCONFIRMED': '동일 장비의 왕복 경로 또는 변환 범위를 확인할 수 없습니다.',
    'MIDDLEBOX_TRANSLATION_PATH_SELECTED': '제출한 순서의 첫 장비를 선택하는 라우트 후보입니다.',
    'MIDDLEBOX_TRANSLATION_CHAIN_ASSUMED': '제출한 변환을 가정한 왕복 라우트와 장비 전달 조건이 일치합니다.',
    'MIDDLEBOX_TRANSLATION_CHAIN_BLOCKED': '변환 경로의 라우트 또는 장비 전달 설정에 차단 후보가 있습니다.',
    'MIDDLEBOX_TRANSLATION_PRIVATE_NAT_UNSUPPORTED': '장비 주소 변환과 사설 NAT를 함께 적용하는 경로는 미확정입니다.',
    'MIDDLEBOX_PRIVATE_NAT_SUBNETS_UNCONFIRMED': '출발 장비, 사설 NAT 및 TGW 부착의 구분된 서브넷을 확인하세요.',
    'PRIVATE_NAT_SECURITY_GROUP_NOT_APPLICABLE': '사설 NAT Gateway에는 보안 그룹이 연결되지 않습니다. 서브넷 ACL은 별도로 검사합니다.',
    'MIDDLEBOX_UPSTREAM_PORT_TRANSLATION_ASSUMED': '앞 장비에서 변환된 목적지 포트가 이 장비에서 유지된다는 가정입니다.',
    'MIDDLEBOX_RETURN_TRACKING_NOT_ASSERTED': '제출 근거에서 응답 연결 추적을 가정하지 않았습니다.',
    'MIDDLEBOX_RETURN_TRACKING_ASSUMED': '요청 SG 허용 후보 및 제출된 연결 추적 가정이 있습니다.',
    'MIDDLEBOX_RETURN_REQUEST_SG_UNCONFIRMED': '요청의 수신·송신 SG 허용 후보가 모두 확인되지 않았습니다.',
    'MIDDLEBOX_SNAT_PATH_UNCONFIRMED': '장비의 변환 주소 또는 응답 경로를 확인하지 못했습니다.',
    'MIDDLEBOX_SNAT_RETURN_BLOCKED': '제출한 주소 변환을 가정한 응답 라우트에 차단이 있습니다.',
    'MIDDLEBOX_SNAT_RETURN_ROUTE_ASSUMED': '제출한 주소 변환을 가정한 응답 라우트 후보입니다.',
    'MIDDLEBOX_PORT_TRANSLATION_ASSUMED': '제출한 TCP 포트 변환을 가정한 장비 정책 검사입니다.',
    'MIDDLEBOX_HOP_LIMIT': '중간장비 독립 검사는 한 라우팅 단계에서 최대 4개 장비까지 수행합니다.',
    'MIDDLEBOX_REPEATED_TARGET': '후속 라우트가 같은 중간장비를 다시 선택합니다. 연속 전달은 미확정입니다.',
    'TGW_ACTIVE_ROUTE': '선택된 라우트가 활성 상태입니다.',
    'TGW_SELECTED_BLACKHOLE': '선택된 라우트가 blackhole 상태입니다.',
    'TGW_ASSOCIATION_NOT_CONFIRMED': '수신 부착의 라우트 테이블 연결 근거가 부족합니다.',
    'VPC_ATTACHMENT_MISSING_OR_AMBIGUOUS': '선택된 VPC 라우트와 일치하는 TGW 부착을 하나로 확인할 수 없습니다.',
    'TGW_PREFIX_LIST_EXPORT_INCOMPLETE': 'TGW 라우트 테이블의 Prefix List 참조 목록이 불완전합니다.',
    'TGW_PREFIX_LIST_EVIDENCE_MISSING': 'TGW 라우트 테이블이 참조하는 IPv4 목록의 제출 근거를 확인하세요.',
    'TGW_PREFIX_LIST_PROFILE_UNSUPPORTED': '해당 TGW 라우트 테이블에는 고객 관리형 IPv4 목록 근거가 필요합니다.',
    'TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED': 'TGW 라우트 테이블, 목록 및 대상 부착의 연결이 미확정입니다.',
    'TGW_PREFIX_LIST_EVIDENCE_CONFLICT': '같은 Prefix List의 버전 또는 IPv4 대역이 제출 자료 사이에서 일치하지 않습니다.',
    'TGW_TABLE_NOT_CONFIRMED': '해당 게이트웨이의 선택된 라우트 테이블이 확인되지 않습니다.',
    'TGW_ROUTE_EXPORT_INCOMPLETE': '라우트 목록 전체가 확보되지 않았습니다.',
    'TGW_PEERING_TARGET_UNCONFIRMED': '피어링의 양면 근거, 활성 상태 또는 정적 라우트가 확인되지 않았습니다.',
    'TGW_GATEWAY_CYCLE': '라우트가 이미 검사한 게이트웨이를 다시 가리킵니다.',
    'TGW_GATEWAY_HOP_LIMIT': '검사할 수 있는 게이트웨이 수를 초과했습니다.',
    'TGW_EQUAL_PREFIX_PRIORITY_UNSUPPORTED': '같은 접두사의 라우트에서 우선순위를 확정할 수 없습니다.',
    'SERVICE_HAIRPIN_TRANSLATION_UNRESOLVED': '같은 Pod가 Service 대상으로 선택된 경우 SNAT·응답 변환 근거가 필요합니다.',
    'SAME_NODE_POD_DIRECT': '동일 노드 내 서로 다른 Pod 경로',
    'SAME_NODE_SOURCE_TUPLE_PRESERVATION_ASSUMED': '출발지 IP·포트 보존 가정',
    'NODE_LOCAL_DIRECT_VETH_ROUTING_ASSUMED': '노드 내부 veth 직접 전달 가정',
    'POLICY_BACKEND_TUPLE_AND_REVERSE_CONNTRACK_ASSUMED': '변환된 백엔드 주소·포트와 응답 연결 추적 가정',
    'CONDITIONAL_NODE_LOCAL_DELIVERY': '조건부 노드 내부 전달',
    'CONDITIONAL_NODE_LOCAL_NO_VPC_BOUNDARY': '조건부 노드 내부 경로의 VPC 경계 비적용',
    'STATIC_BACKEND_LEG_CONDITIONAL': '선택한 백엔드에 대한 조건부 경로 검사입니다.',
    'NAT_SUBNET_INGRESS_TRANSLATED_PORT': 'NAT 서브넷 ACL 수신 · 변환 포트',
    'NAT_SUBNET_INGRESS_PORT_RANGE': 'NAT 서브넷 ACL 수신 · 후보 포트 범위',
    'NAT_RETURN_ROUTE': 'NAT 서브넷에서 출발지로 반환',
    'NAT_REVERSE_MAPPING': 'NAT에서 원래 주소·포트로 복원',
    'IGW_RETURN_SCOPE': '인터넷 게이트웨이 반환 범위',
    'IGW_INGRESS_AND_RUNTIME_UNVERIFIED': 'IGW 반환 및 런타임 연결 근거가 없습니다.',
    'IGW_RETURN_TO_NAT_ASSUMED': 'IGW가 응답을 선택한 NAT로 전달한다고 가정합니다.',
    'REQUEST_DELIVERY_ASSUMED': '출발 요청이 전달됐다는 가정',
    'NAT_MAPPING_AND_TRACKED_SG_REPLY_ASSUMED': 'NAT 매핑과 SG 연결 추적 응답 가정',
    'NAT_RETURN_HYPOTHESIS_IDENTITY_MISMATCH': '가정 파일의 원본 지문 또는 요청 주소·포트가 다릅니다.',
    'NAT_RETURN_HYPOTHESIS_ASSUMPTIONS_INCOMPLETE': 'NAT 반환을 평가하기 위한 가정이 모두 승인되지 않았습니다.',
    'NAT_RETURN_HYPOTHESIS_MAPPING_UNCONFIRMED': '선택한 Public NAT의 공인·사설 주소 연결을 인벤토리에서 확인할 수 없습니다.',
    'EXPLICIT_NAT_RETURN_HYPOTHESIS': 'NAT 변환 포트 가정이 제출한 구성 및 요청과 일치합니다.',
    'SAME_POD_SERVICE_HAIRPIN': '같은 Pod로 돌아오는 Service 경로',
    'CONDITIONAL_HAIRPIN_DNAT_SNAT_CANDIDATE': '가정한 DNAT·SNAT에 따른 조건부 경로',
    'CONDITIONAL_DNAT_AND_HAIRPIN_CANDIDATES': '일반 DNAT와 동일 Pod hairpin 후보',
    'SERVICE_HAIRPIN_BINDING_MISMATCH': '가정 파일의 Pod·노드·Service 또는 주소·포트가 원본 근거와 일치하지 않습니다.',
    'SERVICE_HAIRPIN_BACKEND_CONDITIONAL': '동일 Pod의 변환과 조건부 반환을 계산했습니다.',
    'SERVICE_HAIRPIN_BACKEND_POLICY_UNCONFIRMED': '노드 내부 변환은 계산했으며 적용 정책의 검사 위치는 미확정입니다.',
    'HAIRPIN_NETWORK_POLICY_TUPLE_UNCONFIRMED': 'CNI 훅에서 검사하는 주소·포트와 적용 순서를 확인해야 합니다.',
    'SERVICE_HAIRPIN_NODE_MASQUERADE_ASSUMED': '노드 IP와 명시된 포트로 출발지를 바꾸는 가정',
    'SERVICE_HAIRPIN_REVERSE_CONNTRACK_ASSUMED': '연결 추적을 통한 hairpin 응답 역변환 가정',
    'SERVICE_HAIRPIN_RETURN_TRANSLATION': '동일 Pod hairpin 응답 역변환',
    'ECS_BINDING': '같은 인벤토리의 같은 ECS 태스크 ENI 연결을 확인하지 못했습니다.',
    'EVIDENCE_TIME_WINDOW': '선택한 증거 묶음의 전체 수집 시각 차이가 5분을 초과합니다.',
    'INPUT_RESTRICTED': '입력의 제한 상태로 인해 가상 세션을 수행할 수 없습니다.',
    'UNSUPPORTED_HYPOTHESIS_SOURCE': '가상 세션은 지원되는 HCL 원본에서만 수행합니다.',
    'HYPOTHESIS_NOT_ADMITTED': '가상 주소가 확인된 후보 범위에 포함되지 않습니다.',
    'PLAN_HYPOTHESIS_NOT_CERTIFIED': '신규 인스턴스의 미정 주소와 나머지 계획 정책·경로 검증이 필요합니다.',
    'PLAN_POLICY_NOT_CERTIFIED': '명시적인 Plan 연결 정책과 주소 조건을 확인할 수 없습니다.',
    'HCL_POLICY_NOT_CERTIFIED': '선언에서 같은 VPC의 로컬 경로 및 정책 연결을 확인할 수 없습니다.',
    'HYPOTHETICAL_STATIC_EVALUATION': '임시 주소를 적용한 정적 평가',
    'VISIBLE_ADDRESS_CONFLICT': '입력 안에서 같은 주소의 사용이 확인됩니다.',
    'MEMBERSHIP_OR_IP_STATE_NOT_ESTABLISHED': '서브넷 소속 또는 미할당 주소 상태가 확인되지 않습니다.',
    'STANDARD_SUBNET_RESERVATIONS_NOT_ESTABLISHED': '지원 서브넷의 표준 예약 주소 가정이 필요합니다.',
    'EMPTY_OUTER_DOMAIN': '확인된 후보 주소 범위가 비어 있습니다.',
    'ALL': '조건부 후보 범위 전체 일치', 'NONE': '조건부 후보 범위 일치 없음',
    'SPLIT_ENVELOPE': '일치하는 후보와 일치하지 않는 후보가 함께 있음',
    'CONDITIONAL_PAIR_ENVELOPE': '두 후보 범위에 대한 조건부 정책 평가',
    'ENDPOINT_DOMAIN_UNRESOLVED': '출발지 또는 목적지의 후보 범위를 확정할 수 없습니다.',
    'JOINT_POLICY_VPC_UNSUPPORTED': '두 선언의 같은 VPC 소속이 필요합니다.',
    'SUBNET_CIDR_CONFLICT': '서로 다른 서브넷의 주소 범위가 겹치거나 같은 서브넷 근거가 일치하지 않습니다.',
    'JOINT_POLICY_WORK_LIMIT': '규칙과 주소 구간 조합이 계산 한계를 초과했습니다.',
    'NO_DISTINCT_CANDIDATES': '서로 다른 주소를 가진 후보 쌍이 없습니다.',
    'source_sg_egress': '출발지 보안 그룹 송신',
    'source_nacl_egress': '출발지 서브넷 ACL 송신',
    'source_route': '출발지 라우팅',
    'destination_nacl_ingress': '목적지 서브넷 ACL 수신',
    'destination_sg_ingress': '목적지 보안 그룹 수신',
    'destination_nacl_egress': '목적지 서브넷 ACL 송신',
    'destination_route': '목적지 응답 라우팅',
    'source_nacl_ingress': '출발지 서브넷 ACL 수신',
}
_FIELD_LABELS = {
    'source': '출발지', 'destination': '목적지', 'source_resource': '출발지 리소스 주소',
    'destination_resource': '목적지 리소스 주소', 'protocol': '프로토콜',
    'source_port': '출발 포트', 'destination_port': '목적 포트', 'resource': '리소스 주소',
    'source_ip': '출발지 IPv4', 'destination_ip': '목적지 IPv4',
    'client_ip': '클라이언트 IPv4', 'endpoint_id': 'VPC Endpoint ID', 'endpoint_type': 'VPC Endpoint 유형',
    'excluded_ipv4': '제외할 IPv4 (쉼표 또는 줄바꿈)', 'cidrs': '대조 CIDR (쉼표 또는 줄바꿈)',
    'source_excluded_ipv4': '출발지에서 제외할 IPv4 (선택)',
    'destination_excluded_ipv4': '목적지에서 제외할 IPv4 (선택)',
    'source_ipv4': '출발지 가상 IPv4 (선택)', 'destination_ipv4': '목적지 가상 IPv4 (선택)',
    'standard_aws_reservations': '표준 AWS 예약 주소 전제',
    'approved': '선택한 IPv4 가정을 이번 요청에만 적용',
    'complete_config': '관련 보안 그룹 구성 완전성',
    'complete_nacl_config': '관련 NACL 구성 완전성',
    'complete_routing_config': '관련 라우팅 구성 완전성',
    'assume_direct_private': '직접 프라이빗 통신 전제',
    'assume_tracked_response': '연결 추적 응답 가정',
    'assume_unmodified_default_nacl': '미수정 기본 NACL 가정',
    'sg': '보안 그룹 조건 JSON', 'nacl': 'NACL 조건 JSON', 'route': '라우팅 조건 JSON',
    'rds_source_port': '태스크의 RDS 연결 출발 포트',
    'external_client': '가상 외부 IPv4 클라이언트 사용',
}


def workspace_context(app):
    common = app.snapshot.get('iac_common_model', {})
    input_type = app.snapshot.get('input_type')
    scope = 'inventory' if input_type == 'AWS_INVENTORY_JSON' else 'plan' if input_type == 'TERRAFORM_PLAN_JSON' else 'hcl'
    allowed = {
        name: spec for name, spec in MODES.items()
        if not (name in ('aws_direct', 'aws_egress') and scope != 'inventory')
        and not (name == 'iac_egress' and (scope != 'hcl' or app.snapshot.get('iac_egress_available') is not True))
        and not (name in ('iac_direct', 'domain', 'policy', 'joint_policy', 'hypothetical') and scope == 'inventory')
        and not (name in ('hypothetical', 'joint_hcl_policy') and scope != 'hcl')
        and not (name in ('hypothetical_plan', 'joint_plan_policy') and scope != 'plan')
    }
    return {
        'schema': 'cloudpath-path-workspace-v1', 'input_identity': app.identity,
        'token': app.token, 'server_jobs': True, 'scope': scope, 'scope_label': _SEPARATE_LABELS[scope],
        'resources': common.get('resources', ()), 'relationships_incomplete': common.get('incomplete', True),
        'address_constraints': common.get('address_constraints', ()),
        'analysis_restricted': app.snapshot['analysis_restricted'],
        'endpoints': app.endpoints, 'modes': allowed, 'local_exports': KINDS, 'labels': TEXT_KO, 'field_labels': _FIELD_LABELS,
        'directional_policy_template': {
            'source_excluded_ipv4': [], 'destination_excluded_ipv4': [],
            'request_layers': {k: {'complete_assertion': False, 'rules': []} for k in REQUEST_LAYERS},
            'response_layers': {k: {'complete_assertion': False, 'rules': []} for k in RESPONSE_LAYERS},
        } if 'joint_policy' in allowed else None,
        'notice': _NAT_RUNTIME,
    }


def _inputs(ctx, body):
    if (not isinstance(body, dict) or set(body) not in (
            {'input_identity', 'mode', 'params', 'files'},
            {'input_identity', 'mode', 'params', 'files', 'replay_evidence'})
            or body['input_identity'] != ctx['input_identity']):
        raise ValueError('입력이 교체되었거나 분석 요청 형식이 다릅니다.')
    mode, values, files = body['mode'], body['params'], body['files']
    if not isinstance(mode, str) or mode not in ctx['modes']:
        raise ValueError('현재 입력에서 지원하는 분석을 선택하세요.')
    spec = ctx['modes'][mode]
    if not isinstance(values, dict) or set(values) != set(spec['params']):
        raise ValueError('분석 매개변수가 정확히 일치해야 합니다.')
    required = set(spec['required_files'])
    if not isinstance(files, dict) or not required <= set(files) <= required | set(spec['optional_files']):
        raise ValueError('필수 파일과 선택 파일의 역할을 확인하세요.')
    raw, bindings, total = {}, {}, 0
    for role, entry in files.items():
        if role == 'audit_archive':
            content = read_zip_upload(entry, max_bytes=_MOCK_AUDIT_LIMIT)
            bindings[role] = sha256(content).hexdigest()
            continue
        name, content = validate_files([entry], allow_plan=True)[0]
        total += len(content)
        if not name.endswith('.json') or not content or total > MAX_BYTES:
            raise ValueError('증거는 비어 있지 않은 JSON이어야 하며 합계는 5 MiB까지입니다.')
        raw[role], bindings[role] = content, sha256(content).hexdigest()
    if 'replay_evidence' in body and bindings != body['replay_evidence']:
        raise ValueError('재현 시나리오에 기록된 증거 파일의 지문과 다릅니다.')
    return mode, values, files, raw, bindings


def _domain(identity, values, *, ip=None):
    return {'base_identity': identity, **{k: values[k] for k in _CIDRS},
            'hypothesis': None if ip is None else {'ipv4': ip, 'approved': True}}


def _hypothesis(app, values, *, plan_raw=None):
    if values['approved'] is not True:
        raise ValueError('가상 IPv4 적용을 명시적으로 확인하세요.')
    domains = []
    for side in ('source', 'destination'):
        ip = values[f'{side}_ipv4']
        if not isinstance(ip, str):
            raise ValueError('가상 IPv4 필드를 확인하세요.')
        if ip:
            domains.append(_domain(app.identity, {'resource': values[side+'_resource'],
                'standard_aws_reservations': values['standard_aws_reservations'],
                'excluded_ipv4': [], 'cidrs': []}, ip=ip))
    if not domains:
        raise ValueError('가상 IPv4를 한 개 이상 지정하세요.')
    session = {k: values[k] for k in ('source_resource', 'destination_resource', *_DIRECT[2:], *FLAGS)}
    overlay = {'domain': domains[0]} if len(domains) == 1 else {'domains': domains}
    return evaluate_hypothetical_session((app.resources, app.identity, app.snapshot), {**overlay, 'session': session},
                                         plan_raw=plan_raw)


def _joint_policy(app, values, raw):
    if len(raw) > _JOINT_MAX_BYTES:
        raise ValueError('방향별 정책 파일은 512 KiB까지입니다.')
    rules = _read(raw)
    if set(rules) != {'source_excluded_ipv4', 'destination_excluded_ipv4', 'request_layers', 'response_layers'}:
        raise ValueError('방향별 정책 파일 필드를 확인하세요.')
    request = {k: values[k] for k in (*_DIRECT[2:], 'assume_tracked_response')}
    for side in ('source', 'destination'):
        request[side+'_domain'] = _domain(app.identity, {
            'resource': values[side+'_resource'],
            'standard_aws_reservations': values['standard_aws_reservations'],
            'excluded_ipv4': rules[side+'_excluded_ipv4'], 'cidrs': [],
        })
    return evaluate_joint_policy((app.resources, app.identity, app.snapshot),
                                 {**request, 'request_layers': rules['request_layers'],
                                  'response_layers': rules['response_layers']})


def _joint_attached_policy(app, values, *, plan_raw=None):
    request = {k: values[k] for k in (*_DIRECT[2:], 'assume_tracked_response', 'approved')}
    for side in ('source', 'destination'):
        request[side+'_domain'] = _domain(app.identity, {
            'resource': values[side+'_resource'],
            'standard_aws_reservations': values['standard_aws_reservations'],
            'excluded_ipv4': values[side+'_excluded_ipv4'], 'cidrs': [],
        })
    loaded = (app.resources, app.identity, app.snapshot)
    if plan_raw is None:
        return evaluate_hcl_joint_policy(loaded,request)
    return evaluate_plan_joint_policy(loaded,request,plan_raw=plan_raw)


def _workload(app, mode, values, files, *, allow_partial_targets=False):
    return analyze_workload_upload(
        {'mode': mode, 'input_identity': app.identity, 'files': files,
         'params': {k: v for k, v in values.items() if k != 'external_client'}},
        app.identity, external_client=values.get('external_client', False),
        allow_partial_targets=allow_partial_targets)['result']


def _composed(app, mode, values, files, raw):
    kind = mode.rsplit('_',1)[-1]
    multiple = mode.startswith('ecs_rds_targets_')
    lb_mode = f'ecs_path_{kind}'
    lb = MODES[lb_mode]
    front_files = {k: v for k, v in files.items() if k in lb['required_files'] + lb['optional_files']}
    front = _workload(app, lb_mode, {k: values[k] for k in lb['params']},
                      front_files, allow_partial_targets=multiple)
    front_times = [_timestamp(_read(raw[k]).get('collected_at')) for k in front_files if k != 'prefix_list']
    if multiple:
        result = compose_ecs_rds_targets(front,raw['inventory'],raw['ecs'],raw['rds'],raw['database_targets'],
                                         values['identifier'],values['endpoint_kind'],
                                         prefix_list_raw=raw.get('prefix_list'),frontend_times=front_times)
        return result, {'load_balancer':front}
    database = analyze_rds_upload(
        {'mode': 'session_ecs', 'input_identity': app.identity,
         'files': {k: v for k, v in files.items() if k in ('inventory', 'rds', 'ecs', 'observation', 'prefix_list')},
         'params': {'source_port': values['rds_source_port'],
                    **{k: values[k] for k in _BRIDGE_FIELDS if k != 'rds_source_port'}}}, app.identity)['result']
    time_reason = ecs_rds_time_reason(
        database, _read(raw['observation']).get('collected_at'),
        [*front_times, _timestamp(_read(raw['rds']).get('collected_at'))],
        frontend=front, prefix_list_raw=raw.get('prefix_list'),
    )
    combined = compose_ecs_rds_path(front, database, time_reason is None, time_reason=time_reason)
    return combined, {'load_balancer': front, 'database': database}


def _evaluate(app, mode, values, files, raw):
    request = {'input_identity': app.identity, **values}
    if mode == 'aws_egress':
        return app.analyze_aws_egress(request, nat_return_raw=raw.get('nat_return'))
    if mode == 'iac_egress':
        return app.analyze_iac_egress(request)
    if mode == 'iac_direct':
        return app.analyze(request)
    if mode == 'aws_direct':
        result = app.analyze_aws(request)
        if 'runtime_evidence' in raw:
            return {**result,'runtime_evidence':correlate_runtime_path(raw['runtime_evidence'],result)}
        return result
    if mode in ('domain', 'policy'):
        loaded = (app.resources, app.identity, app.snapshot)
        if mode == 'domain':
            return evaluate_domain(loaded, _domain(app.identity, values))
        return evaluate_policy(loaded, {'domain': _domain(app.identity, values),
                                        **{k: values[k] for k in ('protocol', 'port', 'sg', 'nacl', 'route')}})
    if mode == 'hypothetical':
        return _hypothesis(app, values)
    if mode == 'hypothetical_plan':
        return _hypothesis(app, values, plan_raw=raw['plan_file'])
    if mode == 'joint_policy':
        return _joint_policy(app, values, raw[_JOINT_FILE])
    if mode == 'joint_plan_policy':
        return _joint_attached_policy(app,values,plan_raw=raw['plan_file'])
    if mode == 'joint_hcl_policy':
        return _joint_attached_policy(app,values)
    if mode in ('peering', 'tgw'):
        runner = analyze_peering_upload if mode == 'peering' else analyze_tgw_upload
        return runner({**request, **files}, app.identity)['result']
    upload = {'input_identity': app.identity, 'mode': mode, 'files': files, 'params': values}
    if mode in _WORKLOAD_LABELS:
        return _workload(app, mode, values, files)
    if mode.startswith('rds_session_'):
        return analyze_rds_upload({**upload, 'mode': mode.removeprefix('rds_')}, app.identity)['result']
    if mode.startswith(('interface_session_', 'gateway_session_')):
        return analyze_endpoint_upload({**upload, 'mode': mode.replace('_session_', '_')}, app.identity)['result']
    raise ValueError('지원 분석을 선택하세요.')


def analyze_workspace(app, body):
    context = workspace_context(app)
    if isinstance(body,dict) and isinstance(body.get('mode'),str) and body['mode'] in KINDS:
        return analyze_exports(app,body)
    submitted = isinstance(body, dict) and 'declaration' in body
    if submitted:
        body = body.copy()
        declaration = body.pop('declaration')
        if body.get('mode') not in ('joint_policy','eks_service_session','tgw','aws_egress','s3_policy','s3_ec2','s3_ecs','s3_eks'):
            raise ValueError('직접 입력을 지원하지 않는 모드입니다.')
    provenance=None
    if isinstance(body,dict) and 'originals' in body:
        from backend.iac.workspace_originals import prepare
        body,provenance=prepare(context,body)
    if submitted:
        from backend.iac.workspace_declarations import bind_declaration
        body = bind_declaration(context, body, declaration)
    mode, values, files, raw, bindings = _inputs(context, body)
    if mode == 'collector_mock_audit':
        source = '제출한 Collector 모의 감사 ZIP'
    elif mode == 'hypothetical':
        source = '가상 변경 · Terraform 선언'
    elif mode == 'hypothetical_plan':
        source = '가상 변경 · Terraform 계획'
    elif mode in _INPUT_MODES:
        source = context['scope_label']
    elif mode == 's3_policy':
        source = '첨부 S3 정책 증거'
    else:
        source = '첨부 AWS 인벤토리 및 증거'
    if submitted or mode.startswith('s3_') or mode in ('policy','joint_policy') or 'private_nat' in raw or 'nat_return' in raw:
        source = '사용자 가정 · 실제 상태·권한·완전성 미검증'
        if provenance:
            source += ' / 원본 변환 · 범위와 시점은 사용자 진술'
    elif provenance:
        source = '원본 변환 · 범위와 시점은 사용자 진술, 독립 검증 안 됨'
    original = None
    if mode == 'collector_mock_audit':
        digest = bindings['audit_archive']
        if digest != _MOCK_AUDIT_SHA256:
            raise ValueError('고정 모의 감사 ZIP의 지문과 일치하지 않습니다.')
        result = {
            'status': 'SYNTHETIC_AUDIT_CONSISTENT_ONLY', 'archive_sha256': digest,
            'authenticated_sender': False, 'ledger_verified_at_receiver': False,
            'actual_dispatch': False, 'live_admission': 'DENIED', 'product_gate': 'OPEN',
            'security_measurements': 'NOT_PERFORMED',
        }
        view = None
    elif mode.startswith('s3_'):
        params = values if mode == 's3_policy' else {**values, 'source_kind': mode.removeprefix('s3_')}
        upload = analyze_s3_upload({'input_identity': app.identity, 'files': files, 'params': params}, app.identity)
        result = upload['result']
        diagnostics = upload['diagnostics_ko']
        view = describe_path('s3', result)
        view['s3_diagnostics'] = {key: diagnostics[key] for key in (
            'integrated', 'evidence_reason', 'first_stop', 'independent_findings', 'unresolved', 'notice')}
    elif mode.startswith('ecs_rds_'):
        result, original = _composed(app, mode, values, files, raw)
        view = describe_path('ecs_rds_targets' if mode.startswith('ecs_rds_targets_') else 'ecs_rds',result)
    else:
        result = _evaluate(app, mode, values, files, raw)
        view = (describe_path(mode, result)
                if mode not in {'domain', 'policy', 'joint_policy', 'hypothetical', 'hypothetical_plan'} | _ATTACHED_POLICY_MODES else None)
    reenter = _REENTER | {
        'hypothetical_plan': {'source_ipv4', 'destination_ipv4'},
        'joint_plan_policy': {'source_excluded_ipv4', 'destination_excluded_ipv4'},
        'joint_hcl_policy': {'source_excluded_ipv4', 'destination_excluded_ipv4'},
    }.get(mode, set())
    return {
        'schema': 'cloudpath-path-workspace-result-v1', 'input_identity': app.identity,
        'mode': mode, 'evidence_source_label': source, 'view': view,
        **({'original_provenance':provenance} if provenance else {}),
        'result': result, 'component_evidence': original,
        'scenario': {'schema': PRESET_SCHEMA, 'input_identity': app.identity, 'mode': mode,
                     'params': {k: False if k == 'approved' else v for k, v in values.items() if k not in reenter},
                     'reenter': sorted(values.keys() & reenter), 'evidence_sha256': bindings},
    }
