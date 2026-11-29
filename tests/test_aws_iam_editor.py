"""Browser-generated payload contract, using the existing stateless IAM adapter."""
import copy
import json
import pytest
from backend.aws.iam_web import inspect_workspace
from test_aws_iam_web import sample, raw, request, file
from backend.aws.iam_web import analyze_iam_upload


def base_overlay():
    b = sample('iam_inventory_observed')
    result = inspect_workspace(b)
    o = dict(schema='cloudpath-iam-overlay-v1', account_id=result['before']['account_id'],
             base_identity=result['before']['base_identity'], registered_at='2026-11-29T00:00:00Z', operations=[])
    return b, result, o


def upsert(c, key, record):
    return dict(operation='UPSERT', collection=c, key=key, record=record)


def test_manual_empty_inventory():
    b = json.loads(sample('iam_inventory_hypothetical'))
    for c in ('identities', 'policies', 'attachments'): b[c] = []; b['complete'][c] = False
    result = inspect_workspace(raw(b))
    assert result['before']['base_layer'] == 'HYPOTHETICAL'
    assert result['before']['counts'] == dict(identities=0, policies=0, attachments=0)
    assert result['authorization_status'] == 'NOT_EVALUATED'


def test_new_identity_policy_attachment():
    b, original, o = base_overlay()
    arn = 'arn:aws:iam::123456789012:role/new-role'; ref = 'arn:aws:iam::123456789012:policy/new-policy'
    p = dict(ref=ref,kind='MANAGED',owner_arn=None,policy_id=None,default_version=None,document_version=None,document={'Statement':[]})
    r = dict(identity_arn=arn,kind='IDENTITY_POLICY',policy_ref=ref)
    o['operations'] = [upsert('identities',arn,dict(arn=arn,kind='ROLE',unique_id=None)),upsert('policies',ref,p),upsert('attachments',[arn,r['kind'],ref],r)]
    result = inspect_workspace(b,raw(o))
    assert result['before'] == original['before']
    assert result['after']['counts'] == dict(identities=2, policies=2, attachments=2)
    assert all(result['diff']['counts'][c]['ADDED']==1 for c in result['diff']['counts'])
    assert result['authorization_status'] == 'NOT_EVALUATED'


def test_policy_edit_preserves_original_and_does_not_claim_version():
    b, original, o = base_overlay()
    p = copy.deepcopy(original['before']['effective']['policies'][0]['record'])
    p.update(document={'Statement':[]},default_version=None,document_version=None)
    o['operations'] = [upsert('policies',p['ref'],p)]
    result = inspect_workspace(b,raw(o))
    assert result['before'] == original['before']
    assert result['diff']['counts']['policies']['MODIFIED']==1
    assert result['after']['effective']['policies'][0]['origin']=='HYPOTHETICAL'
    assert any(i['code']=='MANAGED_DEFAULT_VERSION_UNCONFIRMED' for i in result['after']['issues'])


def test_manual_overlay_envelope_parity():
    b, _, o = base_overlay()
    o['operations']=json.loads(sample('iam_overlay_detach'))['operations']
    r=request(); r['files']['inventory']=file(b); r['files']['overlay']=file(raw(o))
    assert analyze_iam_upload(r,r['input_identity']) == inspect_workspace(b,raw(o))


def test_stale_manual_overlay_rejected():
    b, _, o = base_overlay(); o['base_identity']='stale'
    with pytest.raises(ValueError,match='Overlay base or account mismatch'): inspect_workspace(b,raw(o))


def test_duplicate_operation_rejected():
    b, _, o = base_overlay(); ops=json.loads(sample('iam_overlay_detach'))['operations']; o['operations']=ops*2
    with pytest.raises(ValueError,match='Duplicate overlay target'): inspect_workspace(b,raw(o))
