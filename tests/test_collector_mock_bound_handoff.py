import copy
import io
import json
import os
import zipfile
from concurrent.futures import ThreadPoolExecutor

import pytest
from scripts import collector_mock_bound_handoff as b
from scripts import collector_mock_ledger as ledger
from scripts import collector_mock_handoff as public
from scripts.collector_mock_bundle import build_mock_bundles, _bundle
from scripts.collector_plan import PlanError, SCHEMA, plan_digest, record_mock_approval


def ctx():
    plan=dict(schema=SCHEMA,mode='MOCK_ONLY',partition='aws',account='000000000000',region='us-east-1',vpc_id='vpc-00000000',operations=['describe-vpcs','describe-subnets'],max_attempts=4,expires_at=1100)
    receipt=record_mock_approval(plan,plan_digest(plan),1000)
    return plan,receipt,{k:plan[k] for k in ('mode','partition','account','region')}


def fixtures():
    return {'describe-vpcs':[dict(outcome='DONE',elapsed_ms=1,cancelled=False,raw=b'{"Vpcs":[{"VpcId":"vpc-00000000"}]}')],
            'describe-subnets':[dict(outcome='DONE',elapsed_ms=1,cancelled=False,raw=b'{"Subnets":[{"VpcId":"vpc-00000000","SubnetId":"subnet-12345678"}],"secret":"SYNTHETIC_ONLY"}') ]}


def setup(root, finish=True):
    c=ctx();f=fixtures();ledger.transition(root,*c,1000,'REGISTER');a=(root,*c,1001,f)
    if finish:b.execute_bound(*a)
    return a


def preview(a):return b.preview(*a,purpose=b.PURPOSE)
def export(a):return b.confirm(*a,purpose=b.PURPOSE,confirmation=preview(a)['confirmation_private'])
def bundles(a):return build_mock_bundles(*a[1:])
def verify(data,a,audit=None):return b.verify_local(data,*a[:5],bundles(a)['audit'] if audit is None else audit)


def test_workflow(tmp_path):
    a=setup(tmp_path);data=export(a);assert data==export(a)
    assert verify(data,a)['status']=='PRIVATE_SYNTHETIC_BOUND_CONSISTENT'
    terminal=json.loads(next(tmp_path.glob('*.3.json')).read_bytes())
    assert terminal['schema']==ledger.BOUND_SCHEMA and terminal['private_bundle_sha256']==b._hash(data)
    assert ledger.transition(tmp_path,*a[1:4],1002,'INSPECT')['state']=='FINISHED'
    assert b'SYNTHETIC_ONLY' not in data
    assert b'subnet-12345678' in data
    assert preview(a)['authenticated_consent'] is False
    assert verify(data,a)['inventory_imported'] is False


def test_public_handoff_stays_private_free(tmp_path):
    a=setup(tmp_path);p=public.preview(*a,purpose=public.PURPOSE)
    data=public.confirm(*a,purpose=public.PURPOSE,confirmation=p['confirmation_private'])
    assert public.verify_transfer(data,*a[1:5])['status']=='SYNTHETIC_AUDIT_CONSISTENT_ONLY'
    for item in (b'subnet-12345678',b'vpc-00000000',b._hash(export(a)).encode()):assert item not in data


def test_same_aggregate_changed_private_rows(tmp_path):
    a=setup(tmp_path);original=export(a);p=preview(a)
    a[-1]['describe-subnets'][0]['raw']=a[-1]['describe-subnets'][0]['raw'].replace(b'12345678',b'87654321')
    assert bundles(a)['audit']==build_mock_bundles(*a[1:5],fixtures())['audit']
    with pytest.raises(PlanError,match='BOUND_EVIDENCE_MISMATCH'):preview(a)
    with pytest.raises(PlanError):b.confirm(*a,purpose=b.PURPOSE,confirmation=p['confirmation_private'])
    with pytest.raises(PlanError):verify(b._archive(bundles(a)['private']),a)
    assert verify(original,a)['status']=='PRIVATE_SYNTHETIC_BOUND_CONSISTENT'


def test_legacy_finish_not_private_bound(tmp_path):
    a=setup(tmp_path,False);ledger.transition(tmp_path,*a[1:4],1001,'CLAIM')
    audit=json.loads(bundles(a)['audit']['mock-audit.json'])['audit']
    ledger.transition(tmp_path,*a[1:4],1002,'FINISH',audit=audit)
    with pytest.raises(PlanError,match='BOUND_EVIDENCE_MISMATCH'):preview(a)
    with pytest.raises(PlanError):verify(b._archive(bundles(a)['private']),a)


@pytest.mark.parametrize('state',['READY','CLAIMED','REVOKED','ABANDONED','REVOCATION_REQUESTED'])
def test_nonfinished_denied(tmp_path,state):
    a=setup(tmp_path,False)
    if state=='REVOKED':ledger.transition(tmp_path,*a[1:4],1001,'REVOKE')
    elif state!='READY':
        ledger.transition(tmp_path,*a[1:4],1001,'CLAIM')
        if state in ('ABANDONED','REVOCATION_REQUESTED'):ledger.transition(tmp_path,*a[1:4],1002,'ABANDON' if state=='ABANDONED' else 'REQUEST_REVOCATION')
    with pytest.raises(PlanError):preview(a)


@pytest.mark.parametrize('purpose',['','REMOTE','PUBLIC',None,True])
def test_invalid_purpose(tmp_path,purpose):
    a=setup(tmp_path)
    with pytest.raises(PlanError,match='BOUND_PURPOSE'):b.preview(*a,purpose=purpose)


@pytest.mark.parametrize('token',['','0'*64,None,True])
def test_invalid_confirmation(tmp_path,token):
    a=setup(tmp_path)
    with pytest.raises(PlanError,match='BOUND_CONFIRMATION'):b.confirm(*a,purpose=b.PURPOSE,confirmation=token)


def test_failure_consumes_claim(tmp_path):
    a=setup(tmp_path,False);a[-1].pop('describe-subnets')
    with pytest.raises(PlanError):b.execute_bound(*a)
    assert ledger.transition(tmp_path,*a[1:4],1002,'INSPECT')['state']=='ABANDONED'
    with pytest.raises(PlanError):b.execute_bound(*a)


def test_concurrent_execution(tmp_path):
    a=setup(tmp_path,False)
    def once(_):
        try:return b.execute_bound(*a)['status']
        except PlanError:return 'denied'
    with ThreadPoolExecutor(max_workers=4) as pool:out=list(pool.map(once,range(4)))
    assert out.count('BOUND_SYNTHETIC_COMPLETE')==1 and out.count('denied')==3


def test_revocation_race(tmp_path,monkeypatch):
    a=setup(tmp_path,False);original=b._prepare
    def revoke(*args):
        result=original(*args);ledger.transition(tmp_path,*a[1:4],1001,'REQUEST_REVOCATION');return result
    monkeypatch.setattr(b,'_prepare',revoke)
    with pytest.raises(PlanError,match='BOUND_TERMINAL_UNCERTAIN'):b.execute_bound(*a)
    assert ledger.transition(tmp_path,*a[1:4],1002,'INSPECT')['state']=='REVOCATION_REQUESTED'


def test_failed_terminal_write(tmp_path,monkeypatch):
    a=setup(tmp_path,False);original=ledger._append
    def fail(*args,**kw):
        if args[3]=='FINISHED':raise OSError('synthetic failure')
        return original(*args,**kw)
    monkeypatch.setattr(ledger,'_append',fail)
    with pytest.raises(PlanError,match='BOUND_TERMINAL_UNCERTAIN'):b.execute_bound(*a)
    assert ledger.transition(tmp_path,*a[1:4],1002,'INSPECT')['state']=='CLAIMED'
    with pytest.raises(PlanError):b.execute_bound(*a)


@pytest.mark.parametrize('case',['extra','compressed','traversal','trailing','empty','badzip','oversize','audit_only','changed_private','extra_field','wrong_vpc','wrong_count','wrong_manifest','schema','duplicate','unknown_group'])
def test_receiver_rejects(tmp_path,case):
    a=setup(tmp_path);data=export(a);bundle=bundles(a)['private']
    if case=='empty':data=b''
    elif case=='badzip':data=b'badzip'
    elif case=='oversize':data=b'0'*(b.MAX_ARCHIVE+1)
    elif case=='trailing':data+=b'x'
    elif case=='audit_only':data=public._archive(bundles(a)['audit'])
    elif case in ('extra','compressed','traversal'):
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_DEFLATED if case=='compressed' else zipfile.ZIP_STORED) as z:
            for n,v in bundle.items():z.writestr(n,v)
            if case!='compressed':z.writestr('../x' if case=='traversal' else 'extra.json',b'{}')
        data=stream.getvalue()
    elif case=='wrong_manifest':
        bundle['manifest.json']+=b' ';data=b._archive(bundle)
    else:
        d=json.loads(bundle['mock-private.json']);rows=d['projection']['Subnets']
        if case=='changed_private':rows[0]['SubnetId']='subnet-87654321'
        elif case=='extra_field':rows[0]['Secret']='SYNTHETIC_ONLY'
        elif case=='wrong_vpc':rows[0]['VpcId']='vpc-12345678'
        elif case=='wrong_count':rows.clear()
        elif case=='schema':d['schema']='aws-snapshot-v1'
        elif case=='duplicate':rows.append(copy.deepcopy(rows[0]))
        elif case=='unknown_group':d['projection']['Other']=[]
        data=b._archive(_bundle('mock-private.json',d,visibility='PRIVATE'))
    with pytest.raises(PlanError):verify(data,a)


@pytest.mark.parametrize('case',['wrong_digest','missing_field','schema','extra_field'])
def test_bad_terminal(tmp_path,case):
    a=setup(tmp_path);data=export(a);f=next(tmp_path.glob('*.3.json'));obj=json.loads(f.read_bytes())
    if case=='wrong_digest':obj['private_bundle_sha256']='0'*64
    elif case=='missing_field':obj.pop('private_bundle_sha256')
    elif case=='schema':obj['schema']=ledger.SCHEMA
    else:obj['extra']='SYNTHETIC_ONLY'
    f.write_bytes(ledger._canonical(obj))
    with pytest.raises(PlanError):verify(data,a)


def test_busy_ledger(tmp_path):
    a=setup(tmp_path);fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        ledger.fcntl.flock(fd,ledger.fcntl.LOCK_EX|ledger.fcntl.LOCK_NB)
        with pytest.raises(PlanError,match='BOUND_LEDGER_UNAVAILABLE'):preview(a)
    finally:os.close(fd)
