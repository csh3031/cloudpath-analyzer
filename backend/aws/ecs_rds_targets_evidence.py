"""Read supplied per-task RDS evidence for the selected LB node and listener."""

import hashlib
import json
import re
from collections import Counter

from backend.analyzer.path_contract import (
    _standard, compose_ecs_rds_path, describe_ecs_rds_without_database,
)
from backend.aws.ecs_task_evidence import TASK_ARN
from backend.aws.peering_evidence import _load, _timestamp
from backend.aws.policy_evidence import _port
from backend.aws.rds_session_evidence import analyze_rds_session
from backend.iac.plan_adapter import _read

FORMAT = 'cloudpath-ecs-rds-target-paths-v1'
MAX_TARGETS = 16
MAX_BYTES = 5 * 1024 * 1024
_TASK_ID = re.compile(r'[0-9a-f]{32}', re.ASCII)
_ASSUMPTIONS = [
    '해당 LB 노드가 이 등록 대상을 선택하고 ECS 태스크가 RDS 연결을 시작해야 합니다.',
    '응답 검사는 각 요청의 전달과 연결 추적이 성립한다는 조건입니다.',
]


def _digest(profile, raw):
    return f'sha256-{profile}:' + hashlib.sha256(raw).hexdigest()


def _read_targets(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
        raise ValueError('Invalid ECS/RDS targets evidence size')
    doc = _read(raw)
    if set(doc) != {'schema', 'inventory_identity', 'ecs_input_identity', 'rds_input_identity', 'targets'} or doc['schema'] != FORMAT:
        raise ValueError('Invalid ECS/RDS targets wrapper')
    rows = doc['targets']
    if type(rows) is not list or not 1 <= len(rows) <= MAX_TARGETS:
        raise ValueError('Expected one to sixteen ECS/RDS target evidence records')
    targets = {}
    for row in rows:
        if type(row) is not dict or set(row) != {'task_id', 'source_port', 'observation'}:
            raise ValueError('Invalid ECS/RDS target evidence record')
        task = row['task_id']
        if (type(task) is not str or not _TASK_ID.fullmatch(task) or task in targets
                or not _port(row['source_port']) or type(row['observation']) is not dict):
            raise ValueError('Invalid or duplicate ECS/RDS target evidence')
        targets[task] = row
    return doc, targets


def _registered(front):
    grouped = {}
    unknown = 0
    for row in front['targets']:
        arn = row['task_arn']
        if isinstance(arn, str) and (match := TASK_ARN.fullmatch(arn)):
            grouped.setdefault(match[4], []).append(row)
        else:
            unknown += 1
    return grouped, unknown


def ecs_rds_time_reason(database, observation_time, shared_times, *, frontend, prefix_list_raw=None):
    """Check the listener and database evidence at one common comparison time."""
    stamps = [*shared_times, _timestamp(observation_time)]
    if (max(stamps) - min(stamps)).total_seconds() > 300:
        return 'EVIDENCE_TIME_WINDOW'
    if not database.get('destination_endpoint'):
        return None
    dns = database['dns_evidence']
    pairs = [(dns['resolved_at'], dns['ttl_seconds'])]
    if 'member_resolved_at' in dns:
        pairs.append((dns['member_resolved_at'], dns['member_ttl_seconds']))
    answers = [(_timestamp(at), ttl) for at, ttl in pairs]
    stamps.extend(at for at, _ in answers)
    if prefix_list_raw is not None and any(
            row['status'] == 'ENTRIES_CANDIDATE'
            for segment in (frontend, database)
            for row in segment.get('prefix_list_evidence', {}).get('lists', ())):
        stamps.append(_timestamp(_read(prefix_list_raw)['collected_at']))
    latest = max(stamps)
    if (latest - min(stamps)).total_seconds() > 300:
        return 'EVIDENCE_TIME_WINDOW'
    if any((latest - at).total_seconds() >= ttl for at, ttl in answers):
        return 'RDS_DNS_TIME_SCOPE_UNCONFIRMED'
    return None


def compose_ecs_rds_targets(front, inventory_raw, ecs_raw, rds_raw, targets_raw,
                            identifier, endpoint_kind, *, prefix_list_raw=None, frontend_times=()):
    """Evaluate explicitly submitted target associations without selecting a target.

    Evidence is tied to exact original inventory, ECS and RDS input identities.
    Per-task observation is separately validated by the ordinary RDS engine.
    """
    if endpoint_kind not in ('INSTANCE', 'WRITER', 'READER'):
        raise ValueError('Invalid RDS endpoint kind')
    doc, submitted = _read_targets(targets_raw)
    inventory, meta, _ = _load(inventory_raw)
    ecs = _digest('ecs-task-v1', ecs_raw)
    shared_bound = (
        doc['inventory_identity'] == inventory == front['input_identity']
        and doc['ecs_input_identity'] == ecs == front['service_correlation']['ecs_input_identity']
        and doc['rds_input_identity'] == _digest('rds-config-v1', rds_raw)
    )
    shared_times = (*frontend_times, _timestamp(meta['collected_at']),
                    _timestamp(_read(ecs_raw)['collected_at']), _timestamp(_read(rds_raw)['collected_at']))
    registered, unmapped = _registered(front)
    branches = []
    for task in sorted(registered.keys() | submitted.keys()):
        candidates = registered.get(task, [])
        target = candidates[0] if len(candidates) == 1 else {}
        row = submitted.get(task)
        registered_target = bool(target.get('endpoint'))
        database = None
        if not registered_target:
            reason = ('ECS_TARGET_REGISTRATION_UNCONFIRMED' if candidates or unmapped or front['service_correlation']['status'] != 'SERVICE_ELB_CORRELATION_CANDIDATE'
                      else 'ECS_TARGET_NOT_REGISTERED')
        elif not shared_bound:
            reason = 'ECS_RDS_TARGETS_INPUT_MISMATCH'
        elif row is None:
            reason = 'RDS_TARGET_EVIDENCE_MISSING'
        else:
            observation = row['observation']
            try:
                payload = json.dumps(observation, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()
                database = analyze_rds_session(
                    inventory_raw, rds_raw, payload, identifier, 'ecs', row['source_port'],
                    ecs_raw=ecs_raw, task_id=task, prefix_list_raw=prefix_list_raw,
                    endpoint_kind=None if endpoint_kind == 'INSTANCE' else endpoint_kind,
                )
            except (ValueError, RecursionError):
                # A malformed child cannot change the verdict for a different task.
                reason = 'RDS_TARGET_OBSERVATION_INVALID'
        if database is None:
            analysis = describe_ecs_rds_without_database(front, target, registered=registered_target)
        else:
            time_reason = (ecs_rds_time_reason(
                database, row['observation']['collected_at'], shared_times,
                frontend=front, prefix_list_raw=prefix_list_raw,
            ) if database.get('destination_endpoint') else None)
            analysis = compose_ecs_rds_path(front, database, time_reason is None, time_reason=time_reason)
            reason = (time_reason or ('ECS_TARGET_REGISTRATION_UNCONFIRMED' if analysis['binding_status'] == 'UNKNOWN'
                                     else database['reason'] if database['status'] == 'UNKNOWN'
                                     else 'ECS_RDS_TARGET_EVIDENCE_CORRELATED'))
        branches.append({
            **{k: analysis[k] for k in ('request', 'response', 'response_conditional', 'segments', 'binding_status')},
            'label': target.get('task_arn', task),
            'task_id': task,
            'reason': reason,
            'assumptions': _ASSUMPTIONS.copy(),
            'health_check': _standard(target.get('health_check') or {}),
            'rds_member_selection': None if database is None else database.get('member_selection'),
        })
    branch_counts = {
        direction: dict(Counter(branch[direction]['status'] for branch in branches))
        for direction in ('request', 'response')
    }
    setup_reason = ('ECS_RDS_TARGETS_INPUT_MISMATCH' if not shared_bound else
                    'ECS_TARGET_REGISTRATION_UNCONFIRMED' if front['frontend'] is None else
                    'ECS_RDS_TARGETS_NO_RUNTIME_SELECTION')
    return {
        'analysis_type': 'STATIC_AWS_ELB_ECS_RDS_TARGET_CANDIDATES',
        'input_identity': front['input_identity'],
        'target_paths_input_identity': _digest('ecs-rds-target-paths-v1', targets_raw),
        'status': 'ECS_RDS_TARGET_CANDIDATES_EVALUATED' if shared_bound and front['frontend'] is not None else 'UNKNOWN',
        'reason': setup_reason,
        'frontend': front['frontend'],
        'branches': branches,
        'branch_counts': branch_counts,
        'unmapped_registration_count': unmapped,
        'target_selection': 'NOT_OBSERVED',
        'session_status': 'UNKNOWN',
        'authentication_status': 'NOT_EVALUATED',
        'application_status': 'NOT_EVALUATED',
        'live_observation': False,
        'limitations': [
            '선택한 노드와 서비스 대상 그룹에서 제출한 등록·경로 증거만 검사했습니다.',
            '서비스의 실제 대상 선택, 애플리케이션 처리, TLS 및 데이터베이스 인증은 미평가입니다.',
        ],
    }
