"""Local S3 identity-layer sensitivity analysis; never rebind observed evidence."""
import json
from .iam_inventory import register_iam_inventory, _canonical
from .s3_authorization_evidence import analyze_s3_authorization
from .s3_unified_evidence import digest

LABELS = {'ALLOW_CANDIDATE':'IAM 정책 계층에서 일치하는 허용 후보',
          'EXPLICIT_DENY':'IAM 정책 계층에서 일치하는 명시적 거부',
          'NO_MATCHING_ALLOW':'IAM 정책 계층에서 일치하는 허용 없음',
          'UNKNOWN':'IAM 정책 계층 판단 불가'}

REASONS = {
    'INVENTORY_IDENTITY_REQUIRED':'IAM 등록 기반 Identity 증거가 필요합니다.',
    'BASE_ONLY_INVENTORY_IDENTITY_REQUIRED':'가상 변경이 없는 원본 IAM 등록 기반 Identity 증거가 필요합니다.',
    'CROSS_ACCOUNT_UNSUPPORTED':'이번 비교는 동일 계정 요청으로 제한됩니다.',
    'BASE_EVIDENCE_UNCORRELATED':'원본 IAM, 요청 및 통합 증거의 연결이 확인되지 않았습니다.',
    'IDENTITY_OR_POLICY_SET_CHANGE_UNSUPPORTED':'기존 주체 및 정책 목록 자체의 변경은 지원하지 않습니다.',
    'BOUNDARY_CHANGE_UNSUPPORTED':'권한 경계 변경은 이번 비교 범위에 포함되지 않습니다.',
    'POLICY_IDENTITY_CHANGE_UNSUPPORTED':'정책의 고유 식별자 변경은 지원하지 않습니다.',
    'HYPOTHETICAL_VERSION_MUST_BE_UNCONFIRMED':'가상 변경 정책의 실제 버전을 확정할 수 없습니다.',
    'OVERLAY_EVIDENCE_UNRESOLVED':'가상 변경의 참조 또는 증거가 미확정입니다.',
    'PRINCIPAL_MISMATCH':'원본 요청과 IAM 주체 후보가 일치하지 않습니다.',
}

def compare_identity_layer(authorization, identity, overlay, baseline, *, limits=None, organization=None, encryption=None):
    out = dict(schema='cloudpath-s3-iam-what-if-v1', scope='IDENTITY_POLICY_LAYER_ONLY',
               status='UNKNOWN', reason=None, before=None, after=None,
               network_status=baseline['network_status'], network_reused=True,
               baseline_integrated_status=baseline['integrated_status'],
               after_integrated_status='NOT_EVALUATED', authorization_status='UNKNOWN',
               runtime_identity_status='UNKNOWN', api_status='UNKNOWN', live_observation=False,
               input_sha256={'authorization':digest(authorization),'identity':digest(identity),'overlay':digest(overlay)},
               notice_ko='동일 요청의 IAM Identity Policy 계층을 가상 비교합니다. 원본 통합 판정과 네트워크는 유지하며, 지원 범위 내 가상 통합 판정은 별도로 표시합니다.')
    def stop(code):
        out['reason']=code
        out['reason_ko']=REASONS.get(code,'한국어 설명 미등록: 원본 코드를 확인하세요.')
        return out
    if identity is None: return stop('INVENTORY_IDENTITY_REQUIRED')
    e=json.loads(identity)
    if e.get('schema')!='cloudpath-s3-inventory-identity-v1' or e.get('overlay') is not None:
        return stop('BASE_ONLY_INVENTORY_IDENTITY_REQUIRED')
    if baseline['account_scope']!='SAME_ACCOUNT': return stop('CROSS_ACCOUNT_UNSUPPORTED')
    comp=baseline['components']; ctx=comp['identity'].get('inventory_context') or {}
    if (baseline['evidence_status']!='ASSERTED_REQUEST_CORRELATED' or
        comp['identity']['identity_status']!='CORRELATED_CANDIDATE' or
        (comp.get('inventory_source_binding') or {}).get('status')!='ASSERTED_CONFIGURATION_CANDIDATE'):
        return stop('BASE_EVIDENCE_UNCORRELATED')
    inv=e['inventory']; base=register_iam_inventory(_canonical(inv).encode())
    model=register_iam_inventory(_canonical(inv).encode(),overlay)
    # Only existing identity policy edits and attachments among existing records.
    # No change to identity, boundary, trust, group or workload facts.
    def records(m,c,key): return {key(x['record']):x['record'] for x in m['effective'][c]}
    def tables(m):
        return (records(m,'identities',lambda r:r['arn']),records(m,'policies',lambda r:r['ref']),
                records(m,'attachments',lambda r:(r['identity_arn'],r['kind'],r['policy_ref'])))
    ids,p,a=tables(base); ids2,p2,a2=tables(model)
    if ids!=ids2 or set(p)!=set(p2): return stop('IDENTITY_OR_POLICY_SET_CHANGE_UNSUPPORTED')
    boundaries={k for k in a if k[1]=='PERMISSIONS_BOUNDARY'}
    if boundaries!={k for k in a2 if k[1]=='PERMISSIONS_BOUNDARY'} or any(p[k[2]]!=p2[k[2]] for k in boundaries):
        return stop('BOUNDARY_CHANGE_UNSUPPORTED')
    changed={k for k in p if p[k]!=p2[k]}
    for k in changed:
        if any(p[k][f]!=p2[k][f] for f in ('ref','kind','owner_arn','policy_id')):
            return stop('POLICY_IDENTITY_CHANGE_UNSUPPORTED')
        if p2[k]['kind']=='MANAGED' and (p2[k]['default_version'] is not None or p2[k]['document_version'] is not None):
            return stop('HYPOTHETICAL_VERSION_MUST_BE_UNCONFIRMED')
    if any(x['code']!='MANAGED_DEFAULT_VERSION_UNCONFIRMED' or x['key'] not in changed for x in model['issues']):
        return stop('OVERLAY_EVIDENCE_UNRESOLVED')
    rel=ctx['relationship']; selected=set(rel['principal_candidates']+rel['groups'])
    if rel['principal_candidates']!=[baseline['scenario']['principal_arn']]: return stop('PRINCIPAL_MISMATCH')
    keys=sorted(k for k in a2 if k[0] in selected and k[1]=='IDENTITY_POLICY')
    docs=[p2[k[2]]['document'] for k in keys]
    hypothetical=json.loads(authorization); hypothetical['policies']['identity']=docs
    derived=analyze_s3_authorization(_canonical(hypothetical).encode())
    before=comp['authorization']['layers']['identity']; after=derived['layers']['identity']
    out.update(status='COMPARED',reason='LOCAL_IDENTITY_POLICY_COMPARISON',before=before,after=after,
               before_ko=LABELS[before['status']],after_ko=LABELS[after['status']],
               before_policy_refs=comp['identity']['attachments'],after_policy_refs=[{'identity_arn':k[0],'policy_ref':k[2],'document_index':i} for i,k in enumerate(keys)],
               base_identity=base['base_identity'],overlay_identity=model['overlay_identity'],overlay_issues=model['issues'])
    from .s3_iam_integrated_what_if import project_integrated
    projected=project_integrated(authorization, baseline, derived, docs, changed, limits, organization, encryption)
    out.update(integrated_comparison=projected,after_integrated_status=projected['status'])
    return out
