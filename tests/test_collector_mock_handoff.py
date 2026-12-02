import io
import json
import os
import zipfile
import pytest
from scripts import collector_mock_handoff as h
from scripts import collector_mock_ledger as ledger
from scripts.collector_mock_bundle import build_mock_bundles, _bundle
from scripts.collector_mock_pipeline import simulate_projected
from scripts.collector_plan import PlanError, SCHEMA, plan_digest, record_mock_approval


def context():
    p=dict(schema=SCHEMA,mode='MOCK_ONLY',partition='aws',account='000000000000',region='us-east-1',vpc_id='vpc-00000000',operations=['describe-vpcs','describe-subnets'],max_attempts=4,expires_at=1100)
    return p,record_mock_approval(p,plan_digest(p),1000),{k:p[k] for k in ('mode','partition','account','region')}


def fixtures():
    return {'describe-vpcs':[dict(outcome='DONE',elapsed_ms=1,cancelled=False,raw=b'{"Vpcs":[{"VpcId":"vpc-00000000"}],"secret":"SYNTHETIC_TEST_ONLY"}')],
            'describe-subnets':[dict(outcome='DONE',elapsed_ms=1,cancelled=False,raw=b'{"Subnets":[{"VpcId":"vpc-00000000","SubnetId":"subnet-12345678"}]}')]}


def setup(root,state='FINISHED'):
    ctx=context();f=fixtures()
    if state!='UNREGISTERED':ledger.transition(root,*ctx,1000,'REGISTER')
    if state=='REVOKED':ledger.transition(root,*ctx,1001,'REVOKE')
    elif state not in ('UNREGISTERED','READY'):
        ledger.transition(root,*ctx,1001,'CLAIM')
        if state=='FINISHED':ledger.transition(root,*ctx,1002,'FINISH',audit=simulate_projected(*ctx,1001,f)['mock_audit'])
        elif state=='ABANDONED':ledger.transition(root,*ctx,1002,'ABANDON')
        elif state=='REVOCATION_REQUESTED':ledger.transition(root,*ctx,1002,'REQUEST_REVOCATION')
    return ctx,f


def args(root, state='FINISHED'):
    c,f=setup(root,state);return (root,*c,1001,f)


def preview(a):return h.preview(*a,purpose=h.PURPOSE)
def export(a):return h.confirm(*a,purpose=h.PURPOSE,confirmation=preview(a)['confirmation_private'])
def receiver(data,a):return h.verify_transfer(data,*a[1:5])


def test_end_to_end(tmp_path):
    a=args(tmp_path);before={p.name:p.read_bytes() for p in tmp_path.iterdir()}
    p=preview(a);data=export(a);assert data==export(a)
    assert p['authenticated_consent'] is False and p['private_inventory_export'] is False
    assert receiver(data,a)['status']=='SYNTHETIC_AUDIT_CONSISTENT_ONLY'
    assert before=={p.name:p.read_bytes() for p in tmp_path.iterdir()}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert set(z.namelist())==set(h.NAMES)
        raw=b''.join(z.read(n) for n in z.namelist())
    for forbidden in (b'vpc-00000000',b'subnet-12345678',b'SYNTHETIC_TEST_ONLY',b'000000000000',b'us-east-1',p['confirmation_private'].encode(),b'mock-private.json'):
        assert forbidden not in raw


@pytest.mark.parametrize('state',['UNREGISTERED','READY','CLAIMED','REVOKED','ABANDONED','REVOCATION_REQUESTED'])
def test_denied_states(tmp_path,state):
    with pytest.raises(PlanError,match='HANDOFF_LEDGER_NOT_FINISHED'):preview(args(tmp_path,state))


@pytest.mark.parametrize('purpose',['LIVE','PRIVATE','REMOTE','',None,True])
def test_purpose(tmp_path,purpose):
    with pytest.raises(PlanError,match='HANDOFF_PURPOSE'):h.preview(*args(tmp_path),purpose=purpose)


@pytest.mark.parametrize('confirmation',['','0'*64,None,True])
def test_confirmation(tmp_path,confirmation):
    with pytest.raises(PlanError,match='HANDOFF_CONFIRMATION'):h.confirm(*args(tmp_path),purpose=h.PURPOSE,confirmation=confirmation)


def test_changed_audit(tmp_path):
    a=args(tmp_path);p=preview(a);a[-1]['describe-vpcs'][0]['elapsed_ms']=2
    with pytest.raises(PlanError,match='HANDOFF_LEDGER_NOT_FINISHED'):h.confirm(*a,purpose=h.PURPOSE,confirmation=p['confirmation_private'])


def test_wrong_start(tmp_path):
    a=list(args(tmp_path));a[4]=1002
    with pytest.raises(PlanError):preview(a)


def test_incomplete(tmp_path):
    a=args(tmp_path);a[-1].pop('describe-subnets')
    with pytest.raises(PlanError,match='HANDOFF_INCOMPLETE'):preview(a)


def test_busy_ledger(tmp_path):
    a=args(tmp_path);fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        ledger.fcntl.flock(fd,ledger.fcntl.LOCK_EX|ledger.fcntl.LOCK_NB)
        with pytest.raises(PlanError,match='HANDOFF_LEDGER_UNAVAILABLE'):preview(a)
    finally:os.close(fd)


def test_corrupted_ledger(tmp_path):
    a=args(tmp_path);next(tmp_path.glob('*.3.json')).write_bytes(b'{')
    with pytest.raises(PlanError):preview(a)


def test_missing_root(tmp_path):
    a=list(args(tmp_path));a[0]=tmp_path/'missing'
    with pytest.raises(PlanError,match='HANDOFF_LEDGER_UNAVAILABLE'):preview(a)
    assert not a[0].exists()


def archive(bundle,extra=None,compression=zipfile.ZIP_STORED):
    f=io.BytesIO()
    with zipfile.ZipFile(f,'w',compression=compression) as z:
        for n,b in bundle.items():z.writestr(n,b)
        if extra:z.writestr(*extra)
    return f.getvalue()


@pytest.mark.parametrize('case',['private','extra','traversal','compressed','missing','tamper','badzip','empty','oversize','schema','secret','observed','dispatch','bad_audit','noncanonical','duplicate_key'])
def test_recipient_rejection(tmp_path,case):
    a=args(tmp_path);bundle=build_mock_bundles(*a[1:])
    b=bundle['audit'].copy();data=None
    if case=='private':b=bundle['private']
    elif case=='extra':data=archive(b,('extra.json',b'{}'))
    elif case=='traversal':data=archive(b,('../extra',b'{}'))
    elif case=='compressed':data=archive(b,compression=zipfile.ZIP_DEFLATED)
    elif case=='missing':b.pop('manifest.json')
    elif case=='tamper':b['manifest.json']+=b' '
    elif case=='badzip':data=b'not zip'
    elif case=='empty':data=b''
    elif case=='oversize':data=b'0'*(h.MAX_ZIP_BYTES+1)
    elif case=='noncanonical':b['mock-audit.json']+=b' '
    elif case=='duplicate_key':b['mock-audit.json']=b'{"mode":1,"mode":2}\n'
    else:
        d=json.loads(b['mock-audit.json'])
        if case=='schema':d['schema']='aws-snapshot-v1'
        elif case=='secret':d['secret']='SYNTHETIC_TEST_ONLY'
        elif case=='observed':d['observed_inventory']=True
        elif case=='dispatch':d['actual_dispatch']=True
        elif case=='bad_audit':d['audit']['events'][0]['extra']='SYNTHETIC_TEST_ONLY'
        b=_bundle('mock-audit.json',d,visibility='SHAREABLE_SYNTHETIC_ONLY')
    with pytest.raises(PlanError):receiver(archive(b) if data is None else data,a)


def test_receiver_does_not_claim_provenance(tmp_path):
    a=args(tmp_path);data=export(a);r=receiver(data,a)
    assert r['authenticated_sender'] is False and r['ledger_verified_at_receiver'] is False and r['private_inventory_import'] is False
    assert r['actual_dispatch'] is False and r['live_admission']=='DENIED'


def test_same_aggregate_not_private_binding(tmp_path):
    a=args(tmp_path);original=export(a);a[-1]['describe-subnets'][0]['raw']=a[-1]['describe-subnets'][0]['raw'].replace(b'12345678',b'87654321')
    assert export(a)==original  # intentionally aggregate-only: not private-row provenance

@pytest.mark.parametrize('case',['comment','trailing','prefix','member_comment','extra_metadata','different_permissions','reordered','duplicate'])
def test_noncanonical_zip(tmp_path,case):
    a=args(tmp_path);data=export(a)
    if case=='trailing':data+=b'SYNTHETIC_TEST_ONLY'
    elif case=='prefix':data=b'SYNTHETIC_TEST_ONLY'+data
    else:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            b={n:z.read(n) for n in z.namelist()}
        f=io.BytesIO()
        with zipfile.ZipFile(f,'w') as z:
            if case=='comment':z.comment=b'SYNTHETIC_TEST_ONLY'
            for n in reversed(h.NAMES) if case=='reordered' else h.NAMES:
                info=zipfile.ZipInfo(n);info.create_system=3;info.external_attr=0o100600<<16
                if case=='member_comment':info.comment=b'SYNTHETIC_TEST_ONLY'
                if case=='extra_metadata':info.extra=b'\x99\x99\x01\x00x'
                if case=='different_permissions':info.external_attr=0o100644<<16
                z.writestr(info,b[n])
            if case=='duplicate':
                with pytest.warns(UserWarning):z.writestr(h.NAMES[0],b[h.NAMES[0]])
        data=f.getvalue()
    with pytest.raises(PlanError):receiver(data,a)
