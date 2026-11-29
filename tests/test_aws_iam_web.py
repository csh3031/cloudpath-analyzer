import base64
import copy
import hashlib
import json
from pathlib import Path
import pytest
from backend.aws.iam_inventory import register_iam_inventory
from backend.aws.iam_web import analyze_iam_upload, inspect_workspace, explain

D = Path(__file__).resolve().parents[1] / 'samples/aws/phase7_demo'
def sample(name): return (D / (name + '.json')).read_bytes()
def raw(x): return json.dumps(x).encode()
def base(): return sample('iam_inventory_observed')
def overlay(): return json.loads(sample('iam_overlay_detach'))
def file(b, name='input.json'): return {'name': name, 'content_base64': base64.b64encode(b).decode()}
def request(): return {'input_identity': 'current', 'files': {'inventory': file(base())}, 'params': {'selector': None}}

@pytest.mark.parametrize('layer', ['observed', 'planned', 'hypothetical'])
def test_layers(layer):
    b = sample('iam_inventory_' + layer)
    result = inspect_workspace(b)
    assert result['before'] == result['after'] == register_iam_inventory(b)
    assert result['before']['base_layer'] == layer.upper()
    assert result['input_sha256']['inventory'] == hashlib.sha256(b).hexdigest()
    assert not result['diff']['changes'] and result['authorization_status'] == 'NOT_EVALUATED'
    assert result['api_status'] == result['runtime_identity_status'] == 'UNKNOWN'

def test_detach_is_isolated():
    b = base(); o = sample('iam_overlay_detach'); r = inspect_workspace(b, o)
    assert r['before']['counts']['attachments'] == 1 and r['after']['counts']['attachments'] == 0
    assert r['diff']['counts']['attachments']['REMOVED'] == 1
    assert r['diff']['changes'][0]['change'] == 'REMOVED'
    assert inspect_workspace(b)['after'] == r['before']
    assert r['diff']['authorization_change'] == 'NOT_EVALUATED'

@pytest.mark.parametrize('changed,expected', [(True,'MODIFIED'), (False,'ORIGIN_CHANGED')])
def test_policy_edit(changed, expected):
    b = base(); p = copy.deepcopy(json.loads(b)['policies'][0]); o = overlay()
    if changed: p['document']['Statement'][0]['Effect'] = 'Deny'
    o['operations'] = [dict(operation='UPSERT', collection='policies', key=p['ref'], record=p)]
    r = inspect_workspace(b, raw(o)); assert r['diff']['changes'][0]['change'] == expected
    assert r['before']['effective']['policies'][0]['record'] == json.loads(b)['policies'][0]
    assert r['after']['effective']['policies'][0]['origin'] == 'HYPOTHETICAL'
    assert r['authorization_status'] == 'NOT_EVALUATED'

def test_attach_boundary():
    b = base(); a = json.loads(b)['attachments'][0]; a['kind'] = 'PERMISSIONS_BOUNDARY'; o = overlay()
    o['operations'] = [dict(operation='UPSERT', collection='attachments', key=[a['identity_arn'], a['kind'], a['policy_ref']], record=a)]
    r = inspect_workspace(b, raw(o)); assert r['diff']['counts']['attachments']['ADDED'] == 1
    assert r['after']['counts']['attachments'] == 2

@pytest.mark.parametrize('selector', [{'user_arn':'arn:aws:iam::123456789012:user/demo-user'}, {'service':'EC2','workload_ref':'demo-instance'}, {'service':'ECS','workload_ref':'demo-task'}, {'service':'EKS','workload_ref':'demo-pod'}])
def test_relationships(selector):
    r = inspect_workspace(sample('iam_relationship_inventory'), relation_raw=sample('iam_relationships_demo'), selector=selector)
    rel = r['relationships']; assert rel['relationship_status'] == 'CONFIGURATION_CANDIDATE'
    assert len(rel['policy_candidates']) == 1 and rel['runtime_identity_status'] == 'UNKNOWN'
    if selector.get('service') in ('ECS','EKS'):
        assert len(rel['auxiliary_bindings']) == 1
        assert 'demo-execution' not in rel['principal_candidates'][0]

def test_stale_relation():
    b = sample('iam_relationship_inventory'); o = overlay(); o['base_identity'] = register_iam_inventory(b)['base_identity']; o['operations'] = []
    with pytest.raises(ValueError, match='scenario'):
        inspect_workspace(b, raw(o), sample('iam_relationships_demo'), selector={'service':'ECS','workload_ref':'demo-task'})

def test_stale_overlay():
    o = overlay(); o['base_identity'] = 'stale'
    with pytest.raises(ValueError, match='mismatch'): inspect_workspace(base(), raw(o))

@pytest.mark.parametrize('selector', [None, {}, {'service':'ECS'}, {'user_arn':[]}, {'service':'ECS','workload_ref':'demo-task','user_arn':'x'}])
def test_bad_selector(selector):
    with pytest.raises(ValueError): inspect_workspace(sample('iam_relationship_inventory'), relation_raw=sample('iam_relationships_demo'), selector=selector)

def test_selector_without_relation():
    with pytest.raises(ValueError): inspect_workspace(base(), selector={'user_arn':'x'})

def test_korean_unknown():
    b = json.loads(base()); b['policies'] = []
    r = inspect_workspace(raw(b)); i = r['diagnostics_ko']['after'][0]
    assert i['severity'] == 'UNKNOWN' and i['code'] == 'POLICY_REFERENCE_UNRESOLVED'
    assert '확인되지' in i['message'] and '등록되지 않은' in explain('FUTURE_CODE')

@pytest.mark.parametrize('mutation', ['stale','role','path','extension','base64','params','credential','missing','duplicate','nan'])
def test_bad_upload(mutation):
    d = request()
    if mutation == 'stale': d['input_identity'] = 'old'
    elif mutation == 'role': d['files']['other'] = file(base())
    elif mutation == 'path': d['files']['inventory']['name'] = '../input.json'
    elif mutation == 'extension': d['files']['inventory']['name'] = 'input.tf'
    elif mutation == 'base64': d['files']['inventory']['content_base64'] = '!'
    elif mutation == 'params': d['params']['path'] = '/tmp/x'
    elif mutation == 'credential': d['files']['inventory'] = file(raw(dict(json.loads(base()), access_key='example')))
    elif mutation == 'missing': d['files'] = {}
    elif mutation == 'duplicate': d['files']['inventory'] = file(b'{"a":1,"a":2}')
    elif mutation == 'nan': d['files']['inventory'] = file(b'{"a":NaN}')
    with pytest.raises(ValueError): analyze_iam_upload(d, 'current')

def test_upload_preserves_exact_bytes():
    d = request(); r = analyze_iam_upload(d, 'current'); assert r == inspect_workspace(base())

def test_aggregate_limit():
    with pytest.raises(ValueError, match='5 MiB'): inspect_workspace(base(), b' ' * (5*1024*1024))

def test_json_type_changes_are_not_equal():
    b = json.loads(base()); b['policies'][0]['document']['test'] = True
    braw = raw(b); p = copy.deepcopy(b['policies'][0]); p['document']['test'] = 1
    o = overlay(); o['base_identity'] = register_iam_inventory(braw)['base_identity']
    o['operations'] = [dict(operation='UPSERT', collection='policies', key=p['ref'], record=p)]
    assert inspect_workspace(braw, raw(o))['diff']['changes'][0]['change'] == 'MODIFIED'

def test_before_after_separate_objects():
    r = inspect_workspace(base()); r['after']['effective']['policies'].clear()
    assert len(r['before']['effective']['policies']) == 1

def test_relationship_exact_overlay():
    b = sample('iam_relationship_inventory'); o = overlay(); o['base_identity'] = register_iam_inventory(b)['base_identity']
    oraw = raw(o); rel = json.loads(sample('iam_relationships_demo'))
    rel['overlay_identity'] = register_iam_inventory(b, oraw)['overlay_identity']
    result = inspect_workspace(b, oraw, raw(rel), selector={'service':'ECS','workload_ref':'demo-task'})
    assert result['relationships']['policy_candidates'] == []
    assert result['relationships']['authorization_status'] == 'NOT_EVALUATED'
