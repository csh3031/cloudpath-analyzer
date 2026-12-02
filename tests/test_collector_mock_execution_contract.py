import copy
import threading
import pytest
from scripts import collector_mock_execution_contract as gate
from scripts import collector_mock_isolated as isolated
from scripts.collector_mock_ledger import transition, _digest
from scripts.collector_plan import PlanError


def test_fixed_audit_binding():
    assert gate.review_fixed()==_digest(isolated.fixed_audit())


@pytest.mark.parametrize('kind',['policy','role','request','transport','lease','usage','missing','incomplete','context','body','elapsed'])
def test_contract_refusal_before_claim(tmp_path,monkeypatch,kind):
    root=tmp_path/'ledger';root.mkdir(mode=0o700)
    transition(root,*isolated.context(),1001,'REGISTER')
    f=gate._fixture(); op='describe-vpcs';page=f['fixtures'][op][0]
    if kind=='policy':f['policy']['Statement'][0]['Action'].append('ec2:DeleteVpc')
    elif kind=='role':f['caller']['arn']='arn:aws:sts::000000000000:assumed-role/other/session'
    elif kind=='request':page['request']['filters'][0]['values']=['vpc-11111111']
    elif kind=='transport':f['intents'][op][0]['verify_tls']=False
    elif kind=='lease':f['lease']['persist']=True
    elif kind=='usage':f['uses'][op][0]['end_ms']+=1
    elif kind=='missing':f['fixtures']={};f['intents']={};f['uses']={}
    elif kind=='incomplete':page['cancelled']=True
    elif kind=='context':f['plan']['region']='ap-northeast-2'
    elif kind=='body':page['raw']=b'{"Vpcs":[]}'
    else:page['elapsed_ms']=2;f['uses'][op][0]['end_ms']+=1
    monkeypatch.setattr(gate,'_fixture',lambda:f)
    monkeypatch.setattr(isolated,'_trial',lambda *a:pytest.fail('unexpected launch'))
    with pytest.raises(PlanError):isolated.execute_isolated(root,threading.Event())
    assert transition(root,*isolated.context(),1001,'INSPECT')['state']=='READY'


def test_child_mismatch_abandons(tmp_path,monkeypatch):
    root=tmp_path/'ledger';root.mkdir(mode=0o700)
    transition(root,*isolated.context(),1001,'REGISTER')
    audit=copy.deepcopy(isolated.fixed_audit());audit['attempts']=0
    monkeypatch.setattr(isolated,'_trial',lambda *a:(audit,{}))
    with pytest.raises(PlanError):isolated.execute_isolated(root,threading.Event())
    assert transition(root,*isolated.context(),1001,'INSPECT')['state']=='ABANDONED'


def test_review_and_commit(tmp_path,monkeypatch):
    root=tmp_path/'ledger';root.mkdir(mode=0o700)
    transition(root,*isolated.context(),1001,'REGISTER')
    monkeypatch.setattr(isolated,'_trial',lambda *a:(isolated.fixed_audit(),{}))
    out=isolated.execute_isolated(root,threading.Event())
    assert out['offline_contract_review']=='FIXED_SYNTHETIC_CONSISTENT'
    assert out['audit_sha256']==gate.review_fixed() and out['actual_dispatch'] is False
    assert out['live_admission']=='DENIED' and out['product_gate']=='OPEN'


def test_cancel_after_review(tmp_path,monkeypatch):
    root=tmp_path/'ledger';root.mkdir(mode=0o700)
    transition(root,*isolated.context(),1001,'REGISTER');ev=threading.Event()
    def review():ev.set();return gate.review_fixed()
    monkeypatch.setattr(isolated,'review_fixed',review)
    monkeypatch.setattr(isolated,'_trial',lambda *a:pytest.fail('unexpected launch'))
    with pytest.raises(PlanError,match='CANCELLED'):isolated.execute_isolated(root,ev)
    assert transition(root,*isolated.context(),1001,'INSPECT')['state']=='READY'
