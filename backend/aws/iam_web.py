"""G5 local IAM workspace adapter: no persistence, AWS calls, or permission verdict.

The existing inventory/relationship validators remain authoritative. Inputs are
original normalized JSON bytes; the web envelope never accepts filesystem paths.
"""
import copy
import hashlib
from .iam_inventory import COLLECTIONS, register_iam_inventory, _canonical
from .iam_relationships import inspect_iam_relationships
from backend.iac.upload_snapshot import validate_files, MAX_BYTES

REASONS = {
    'IDENTITY_REFERENCE_UNRESOLVED': '연결 대상 IAM 주체가 등록 목록에서 확인되지 않습니다.',
    'POLICY_REFERENCE_UNRESOLVED': '연결 대상 정책이 등록 목록에서 확인되지 않습니다.',
    'MULTIPLE_BOUNDARIES': '동일 주체에 여러 권한 경계가 등록되어 있습니다.',
    'INLINE_OWNER_UNRESOLVED': '인라인 정책의 소유 주체가 확인되지 않습니다.',
    'POLICY_DOCUMENT_UNRESOLVED': '정책 문서가 제출되지 않았습니다.',
    'MANAGED_POLICY_ID_UNRESOLVED': '관리형 정책의 고유 ID가 확인되지 않습니다.',
    'MANAGED_DEFAULT_VERSION_UNCONFIRMED': '관리형 정책의 기본 버전과 문서 버전 일치가 확인되지 않습니다.',
    'IDENTITY_UNIQUE_ID_UNRESOLVED': 'IAM 주체의 고유 ID가 확인되지 않습니다.',
    'COLLECTION_INCOMPLETE': '해당 등록 목록의 완전성이 확인되지 않습니다.',
    'INVENTORY_UNRESOLVED': '등록 구성에 미확정 근거가 있습니다.',
    'MEMBERSHIP_INCOMPLETE': '그룹 소속 목록의 완전성이 확인되지 않습니다.',
    'BINDINGS_INCOMPLETE': '워크로드 역할 연결 목록의 완전성이 확인되지 않습니다.',
    'APPLICATION_ROLE_MISSING_OR_AMBIGUOUS': '애플리케이션 역할이 없거나 여러 후보로 미확정입니다.',
}


def explain(code):
    return REASONS.get(code, '등록되지 않은 진단 사유입니다. 원본 코드와 근거를 확인하세요.')


def _key(collection, record):
    if collection == 'identities':
        return record['arn']
    if collection == 'policies':
        return record['ref']
    return (record['identity_arn'], record['kind'], record['policy_ref'])


def compare_registration(before, after):
    """Compare validated registration models, not permissions or AWS state."""
    changes = []
    counts = {}
    for collection in COLLECTIONS:
        old = {_key(collection, x['record']): x for x in before['effective'][collection]}
        new = {_key(collection, x['record']): x for x in after['effective'][collection]}
        totals = dict(ADDED=0, REMOVED=0, MODIFIED=0, ORIGIN_CHANGED=0, UNCHANGED=0)
        for key in sorted(old.keys() | new.keys()):
            a, b = old.get(key), new.get(key)
            if a is None:
                kind = 'ADDED'
            elif b is None:
                kind = 'REMOVED'
            elif _canonical(a['record']) != _canonical(b['record']):
                kind = 'MODIFIED'
            elif a['origin'] != b['origin']:
                kind = 'ORIGIN_CHANGED'
            else:
                kind = 'UNCHANGED'
            totals[kind] += 1
            if kind != 'UNCHANGED':
                # Records already exist in before/after; avoid duplicating documents.
                changes.append({'collection': collection, 'key': list(key) if isinstance(key, tuple) else key,
                                'change': kind, 'before_origin': a['origin'] if a else None,
                                'after_origin': b['origin'] if b else None})
        counts[collection] = totals
    return {'scope': 'CONFIGURATION_ONLY', 'counts': counts, 'changes': changes,
            'authorization_change': 'NOT_EVALUATED'}


def inspect_workspace(base_raw, overlay_raw=None, relation_raw=None, *, selector=None):
    supplied = {'inventory': base_raw, 'overlay': overlay_raw, 'relationships': relation_raw}
    if not isinstance(base_raw, bytes) or any(x is not None and not isinstance(x, bytes) for x in supplied.values()):
        raise ValueError('Expected original JSON bytes')
    if sum(len(x) for x in supplied.values() if x is not None) > MAX_BYTES:
        raise ValueError('Total IAM input exceeds 5 MiB')
    before = register_iam_inventory(base_raw)
    after = copy.deepcopy(before) if overlay_raw is None else register_iam_inventory(base_raw, overlay_raw)
    if (relation_raw is None) != (selector is None):
        raise ValueError('Relationship input and selector must be supplied together')
    relation = None
    if selector is not None:
        if not isinstance(selector, dict):
            raise ValueError('Invalid relationship selector')
        if set(selector) == {'user_arn'} and isinstance(selector['user_arn'], str):
            selection = {'user_arn': selector['user_arn']}
        elif set(selector) == {'service', 'workload_ref'} and all(isinstance(v, str) for v in selector.values()):
            selection = {'workload': (selector['service'], selector['workload_ref'])}
        else:
            raise ValueError('Select exactly one user or workload')
        # Do not silently rebind relationships from another scenario or overlay.
        relation = inspect_iam_relationships(base_raw, relation_raw, overlay_raw=overlay_raw, **selection)
    diagnostics = {}
    for label, model in (('before', before), ('after', after)):
        diagnostics[label] = [{'code': i['code'], 'key': i['key'], 'message': explain(i['code']),
                               'severity': 'UNKNOWN'} for i in model['issues']]
    diagnostics['relationships'] = None if relation is None else [
        {'code': c, 'message': explain(c), 'severity': 'UNKNOWN'} for c in relation['issues']]
    return {'schema': 'cloudpath-iam-workspace-result-v1',
            'input_sha256': {k: hashlib.sha256(v).hexdigest() for k, v in supplied.items() if v is not None},
            'before': before, 'after': after, 'diff': compare_registration(before, after),
            'relationships': relation, 'relationship_selection': selector,
            'diagnostics_ko': diagnostics, 'authorization_status': 'NOT_EVALUATED',
            'runtime_identity_status': 'UNKNOWN', 'api_status': 'UNKNOWN', 'live_observation': False,
            'notice_ko': '제출된 구성의 등록 및 변경 비교입니다. 실제 권한 허용·차단, 런타임 주체 또는 AWS API 성공을 판정하지 않습니다.'}


def analyze_iam_upload(data, current_identity):
    if not isinstance(data, dict) or set(data) != {'input_identity', 'files', 'params'} or data['input_identity'] != current_identity:
        raise ValueError('Invalid or stale IAM request')
    files, params = data['files'], data['params']
    if not isinstance(files, dict) or not {'inventory'} <= set(files) <= {'inventory', 'overlay', 'relationships'}:
        raise ValueError('Incorrect IAM file roles')
    if not isinstance(params, dict) or set(params) != {'selector'}:
        raise ValueError('Invalid IAM parameters')
    raw = {}
    for role, entry in files.items():
        name, content = validate_files([entry], allow_plan=True)[0]
        if not name.endswith('.json'):
            raise ValueError('JSON evidence only')
        raw[role] = content
    return inspect_workspace(raw['inventory'], raw.get('overlay'), raw.get('relationships'), selector=params['selector'])
