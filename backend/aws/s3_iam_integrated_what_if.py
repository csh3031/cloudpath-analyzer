"""Counterfactual S3 composition over an already correlated original request.
Never rebind original sidecars or manufacture observation timestamps/versions.
Only used by the validated same-account inventory overlay adapter.
"""
import json
from .s3_resource_grant_evidence import evaluate_resource_grant
from .s3_kms_evidence import _analyze_s3_kms
from .s3_kms_acl_composition import evaluate_kms_composition

PASS = ('ALLOW_CANDIDATE', 'NOT_APPLICABLE')
LABELS = {
    'CONDITIONAL_ACCESS_CANDIDATE': '가상 구성 기준 조건부 접근 가능 후보',
    'POLICY_DENY_CANDIDATE': '가상 구성 기준 명시적 거부 후보 (실제 요청 차단 미검증)',
    'NO_SUPPORTED_GRANT_CANDIDATE': '지원 범위 내 접근 허용 경로 없음 (실제 요청 차단 미검증)',
    'NETWORK_PATH_BLOCKED_CANDIDATE': '고정 네트워크 경로 차단 후보',
    'ENDPOINT_POLICY_BLOCK_CANDIDATE': '고정 Endpoint 정책 차단 후보',
    'UNKNOWN': '가상 통합 판단 불가 — 미확정 근거 확인',
}
REASONS = {
    'FIXED_NETWORK_OR_ENDPOINT_BLOCK': '원본 네트워크 또는 Endpoint 차단 조건 유지',
    'MATCHING_POLICY_DENY': '동일 가상 요청에 일치하는 명시적 거부 정책',
    'SUPPORTED_GRANT_PATH': '지원되는 허용 경로와 고정 제약 조건 충족 후보',
    'NO_SUPPORTED_GRANT': '지원 범위에서 직접 IAM 허용 및 Bucket 직접 허용 경로 없음',
    'UNRESOLVED_CONSTRAINTS': '필수 제약 또는 지원 범위 미확정',
    'SHARED_SESSION_POLICY_CHANGED': '가상 수정 정책이 Session 관리형 정책과도 연결되어 적용 시점 미확정',
}


def project_integrated(authorization, baseline, derived, docs, changed_refs, limits_raw, organization_raw, encryption_raw):
    """Use original validated fixed components and re-evaluate affected grant paths.

    Baseline unresolved requirements are retained except those explicitly recomputed.
    Policy and KMS projections are not observation evidence. Unknown/unsupported
    grants are never promoted to success or denial by absence alone.
    """
    c = baseline['components']
    lim0 = c['limits']; org = c['organization']; net = c['network']
    layer = derived['layers']['identity']
    statuses = {'identity': layer['status'], 'bucket': derived['layers']['bucket']['status'],
                'endpoint': derived['layers']['endpoint']['status'],
                **{k: lim0[k]['status'] for k in ('boundary', 'session')},
                **{k: org[k]['status'] for k in ('scp', 'rcp')}}
    result = dict(schema='cloudpath-s3-integrated-what-if-v1', scope='SUPPORTED_SAME_ACCOUNT_HYPOTHETICAL',
                  status='UNKNOWN', reason=None, status_ko=None, reason_ko=None, grant_path=None,
                  first_stop=None, denial_layers=[], unresolved=[], layers=statuses,
                  identity_grant_status='UNKNOWN', resource_grant=None, kms=None, kms_composition=None,
                  acl_composition=c['acl_composition'], network_reused=True,
                  source_evidence_status=baseline['evidence_status'],
                  source_input_identity=baseline['input_identity'],
                  network_status=baseline['network_status'], api_status='UNKNOWN',
                  authorization_status='UNKNOWN', runtime_identity_status='UNKNOWN', live_observation=False,
                  notice_ko='원본 증거에 고정된 가상 통합 비교입니다. 실제 AWS 인증·권한·API 성공을 검증하지 않습니다.')
    def finish(status, reason, **kw):
        return result | dict(status=status, reason=reason, status_ko=LABELS[status], reason_ko=REASONS[reason], **kw)
    # A session policy may reference the same managed policy as the changed IAM
    # document. Its effective version at runtime cannot be inferred from an overlay.
    if limits_raw is not None:
        s = json.loads(limits_raw)['session']
        if any(row['arn'] in changed_refs for row in s['managed_policies']):
            result['unresolved'] = list(baseline['unresolved']) + ['SHARED_SESSION_POLICY_CHANGED']
            return finish('UNKNOWN', 'SHARED_SESSION_POLICY_CHANGED')
    path_statuses = [statuses[k] for k in ('identity', 'boundary', 'session')]
    if 'EXPLICIT_DENY' in path_statuses:
        grant = 'EXPLICIT_DENY_CANDIDATE'
    elif 'UNKNOWN' in path_statuses:
        grant = 'UNKNOWN'
    elif 'NO_MATCHING_ALLOW' in path_statuses:
        grant = 'IDENTITY_GRANT_BLOCKED_CANDIDATE'
    elif path_statuses[0] == 'ALLOW_CANDIDATE' and all(x in PASS for x in path_statuses[1:]):
        grant = 'IDENTITY_GRANT_CANDIDATE'
    else:
        grant = 'UNKNOWN'
    lim = lim0 | {'identity_grant_status': grant}
    # The original exact bucket policy bytes and correlated attachment evidence
    # remain valid for this scenario. Only the derived identity layer is changed.
    resource = evaluate_resource_grant(authorization, derived, lim, org)
    kms = _analyze_s3_kms(authorization, encryption_raw, hypothetical_identity_documents=docs)
    kms_comp = evaluate_kms_composition(authorization, encryption_raw, limits_raw, organization_raw, None, kms, lim, org)
    result.update(identity_grant_status=grant, resource_grant=resource,
                  kms=kms, kms_composition=kms_comp)
    # Existing unified requirements for unchanged network, organization, ACL,
    # endpoint, bucket, source binding and other service restrictions still apply.
    recomputed = {'DIRECT_IDENTITY_GRANT_OR_LIMITS', 'KMS_COMPOSITION_UNSUPPORTED_OR_UNKNOWN', 'KMS_S3_REGION_BINDING'}
    unresolved = [k for k in baseline['unresolved'] if k not in recomputed]
    direct_ok = grant == 'IDENTITY_GRANT_CANDIDATE'
    resource_ok = resource['status'] == 'RESOURCE_GRANT_ALLOW_CANDIDATE'
    kms_ok = kms_comp['status'] in ('NOT_REQUIRED_CANDIDATE', 'DECRYPT_ACCESS_CANDIDATE')
    if not kms_ok: unresolved.append('KMS_COMPOSITION_UNSUPPORTED_OR_UNKNOWN')
    if kms_comp['status'] == 'DECRYPT_ACCESS_CANDIDATE' and (net is None or json.loads(encryption_raw)['object']['region'] != net['network']['endpoint_configuration']['region']):
        unresolved.append('KMS_S3_REGION_BINDING')
    if not (direct_ok or resource_ok): unresolved.append('DIRECT_IDENTITY_GRANT_OR_LIMITS')
    result['unresolved'] = unresolved
    result['denial_layers'] = [k for k, v in statuses.items() if v == 'EXPLICIT_DENY']
    if kms['kms_status'] == 'EXPLICIT_DENY_CANDIDATE': result['denial_layers'].append('kms_policy')
    if kms_comp['status'] == 'EXPLICIT_DENY_CANDIDATE': result['denial_layers'].append('kms_guardrails')
    # Preserve path-specific ordering; never turn a later independent policy
    # finding into a reached network stop. A policy deny is a hypothetical
    # independent finding, even when no full access verdict is possible.
    if baseline['integrated_status'] in ('NETWORK_PATH_BLOCKED_CANDIDATE', 'ENDPOINT_POLICY_BLOCK_CANDIDATE'):
        return finish(baseline['integrated_status'], 'FIXED_NETWORK_OR_ENDPOINT_BLOCK', first_stop=baseline['first_stop'])
    if net is None or net['binding_status'] != 'CORRELATED_CANDIDATE' or baseline['network_status'] != 'CONDITIONAL_CANDIDATE':
        return finish('UNKNOWN', 'UNRESOLVED_CONSTRAINTS')
    if any(statuses[k] == 'EXPLICIT_DENY' for k in statuses):
        return finish('POLICY_DENY_CANDIDATE', 'MATCHING_POLICY_DENY')
    if not unresolved and (direct_ok or resource_ok):
        return finish('CONDITIONAL_ACCESS_CANDIDATE', 'SUPPORTED_GRANT_PATH', grant_path='IDENTITY' if direct_ok else 'RESOURCE_POLICY')
    # This is not a universal implicit denial. Restrict the absence result to
    # the bounded profile, with known fixed constraints and no bucket grant.
    if (set(unresolved) == {'DIRECT_IDENTITY_GRANT_OR_LIMITS'} and
        grant == 'IDENTITY_GRANT_BLOCKED_CANDIDATE' and
        all(statuses[k] in PASS for k in ('boundary', 'session', 'scp', 'rcp')) and
        statuses['identity'] == 'NO_MATCHING_ALLOW' and statuses['bucket'] == 'NO_MATCHING_ALLOW' and
        resource['status'] == 'NO_DIRECT_GRANT_CANDIDATE' and
        all(json.loads(authorization)['complete'].values())):
        return finish('NO_SUPPORTED_GRANT_CANDIDATE', 'NO_SUPPORTED_GRANT')
    return finish('UNKNOWN', 'UNRESOLVED_CONSTRAINTS')
