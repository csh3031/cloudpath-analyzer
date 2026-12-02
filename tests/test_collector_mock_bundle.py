import hashlib
import json
import pytest
from scripts.collector_plan import SCHEMA, PlanError, record_mock_approval, plan_digest
from scripts.collector_mock_bundle import build_mock_bundles
from backend.aws.snapshot import load_aws_snapshot

A, B = 'describe-vpcs', 'describe-subnets'
V = 'vpc-00000000'
SECRET = 'SYNTHETIC_NOT_REAL_SECRET'


def page(group, rows, token=None, **kw):
    raw = {group: rows, 'ignored': SECRET}
    if token is not None:
        raw['NextToken'] = token
    return dict(outcome='MORE' if token else 'DONE', elapsed_ms=1, cancelled=False,
                raw=json.dumps(raw).encode()) | kw


def v(**kw):
    return page('Vpcs', [{'VpcId': V}], **kw)


def s(identifier='00000000', token=None, **kw):
    return page('Subnets', [{'VpcId': V, 'SubnetId': 'subnet-'+identifier}], token, **kw)


def build(fixtures=None, *, budget=4, mutate=None):
    p = dict(schema=SCHEMA, mode='MOCK_ONLY', account='000000000000', partition='aws',
             region='us-east-1', vpc_id=V, operations=[A, B], max_attempts=budget, expires_at=1100)
    receipt = record_mock_approval(p, plan_digest(p), 1000)
    if mutate:
        mutate(p, receipt)
    return build_mock_bundles(p, receipt, dict(mode='MOCK_ONLY', account=p['account'],
                              partition='aws', region='us-east-1'), 1000,
                              {A:[v()], B:[s()]} if fixtures is None else fixtures)


def docs(result):
    return json.loads(result['private']['mock-private.json']), json.loads(result['audit']['mock-audit.json'])


def test_complete():
    private, audit = docs(build())
    assert private['status'] == audit['status'] == 'MOCK_PLAN_COMPLETE'
    assert private['operations'] == {A:'MOCK_COMPLETE', B:'MOCK_COMPLETE'}
    assert private['projection']['Subnets'][0]['SubnetId'] == 'subnet-00000000'


@pytest.mark.parametrize('group,name,visibility',[('private','mock-private.json','PRIVATE'),
    ('audit','mock-audit.json','SHAREABLE_SYNTHETIC_ONLY')])
def test_manifest(group,name,visibility):
    bundle = build()[group]
    assert set(bundle) == {name, 'manifest.json'}
    m = json.loads(bundle['manifest.json'])
    assert m['visibility'] == visibility and m['files'] == {name:{'bytes':len(bundle[name]),
           'sha256':hashlib.sha256(bundle[name]).hexdigest()}}
    assert hashlib.sha256(bundle[name]+b' ').hexdigest() != m['files'][name]['sha256']


def test_no_private_reference_in_audit():
    b = build()
    shared = b''.join(b['audit'].values())
    for forbidden in (V, 'subnet-00000000', SECRET, '000000000000', 'us-east-1',
                      'mock-private.json', 'plan_sha256', hashlib.sha256(b['private']['mock-private.json']).hexdigest()):
        assert forbidden.encode() not in shared


def test_determinism():
    assert build() == build()


def test_audit_independent_of_resource_identifiers():
    assert build()['audit'] == build({A:[v()],B:[s('11111111')]})['audit']


@pytest.mark.parametrize('fixtures,reason',[
    ({A:[v()]},'INCOMPLETE_FIXTURE'),
    ({A:[v()], B:[s(token=SECRET)]},'INCOMPLETE_FIXTURE'),
    ({A:[v()], B:[s(token=SECRET),s()]},'DUPLICATE_RESOURCE_ID'),
    ({A:[v()], B:[s(outcome='DENIED')]},'DENIED'),
    ({A:[v()], B:[s(cancelled=True)]},'CANCELLED_OR_INVALID'),
    ({A:[v()], B:[s(raw=b'{')]},'INVALID_RESPONSE_JSON')])
def test_incomplete(fixtures,reason):
    private, audit = docs(build(fixtures))
    assert private['status'] == audit['status'] == 'MOCK_PLAN_INCOMPLETE'
    assert private['operations'][B] == 'UNKNOWN' and set(private['projection']) == {'Vpcs'}
    assert audit['audit']['stop'] == reason


def test_budget():
    p,a = docs(build({A:[v()],B:[s(token=SECRET),s('11111111')]},budget=2))
    assert p['status']=='MOCK_PLAN_INCOMPLETE' and a['audit']['stop']=='BUDGET_EXHAUSTED_OR_INVALID'


def test_empty_not_real_inventory():
    p,a = docs(build({A:[page('Vpcs',[])],B:[page('Subnets',[])]}))
    assert p['status']=='MOCK_PLAN_COMPLETE' and p['projection']['Vpcs']==[]
    assert p['observed_inventory'] is a['observed_inventory'] is False


@pytest.mark.parametrize('group,name',[('private','mock-private.json'),('audit','mock-audit.json')])
def test_not_snapshot(group,name):
    with pytest.raises(ValueError):
        load_aws_snapshot(build()[group][name])


def test_no_claim_of_live_security():
    for p in docs(build()):
        assert p['mode']=='MOCK_ONLY' and p['actual_dispatch'] is False and p['security_measurements']=='NOT_PERFORMED'


def test_changed_plan():
    with pytest.raises(PlanError,match='PLAN_CHANGED'):
        build(mutate=lambda p,r:p.update(vpc_id='vpc-11111111'))


def test_no_input_secret_in_errors():
    with pytest.raises(PlanError) as e:
        build({A:[v(raw=SECRET)]})
    assert SECRET not in str(e.value)


def test_multiple_pages():
    p,a = docs(build({A:[v()],B:[s(token=SECRET),s('11111111')]}))
    assert len(p['projection']['Subnets'])==2 and a['audit']['attempts']==3
    assert SECRET not in json.dumps(p) and SECRET not in json.dumps(a)
