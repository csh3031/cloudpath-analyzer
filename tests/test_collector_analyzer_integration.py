import copy
import json
import socket
import subprocess
import threading
import pytest
from scripts import collector_analyzer_integration as m
from scripts import collector_adapter_contract as adapter
from scripts import collector_offline_execution as execution
from test_collector_adapter_contract import setup
from test_collector_session_contract import fixture


def inputs():
    f,s,d=setup(); v=f['plan']['vpc_id']
    f['fixtures']['describe-vpcs'][0]['raw']=json.dumps({'Vpcs':[{'VpcId':v,'CidrBlock':'10.0.0.0/16','State':'available','Tags':[{'Key':'private','Value':'discard'}]}]}).encode()
    f['fixtures']['describe-subnets'][0]['raw']=json.dumps({'Subnets':[{'VpcId':v,'SubnetId':'subnet-12345678','CidrBlock':'10.0.1.0/24','State':'available'}]}).encode()
    return f,s,d


def test_preview():
    f,s,d=inputs(); before=copy.deepcopy(f); p=m.preview(s,d,f)
    assert p['summary']['resources']==2 and p['summary']['nodes']==2 and p['summary']['edges']>=1
    assert p['summary']['observed_inventory'] is False and p['summary']['packet_observation'] is False
    assert p['summary']['analysis_restricted'] is True and p['live_admission']=='DENIED'
    assert f==before and 'vpc-' not in str(p) and 'discard' not in str(p)


def test_confirmation_binds_result():
    f,s,d=inputs(); a=m.preview(s,d,f); f['fixtures']['describe-subnets'][0]['raw']=b'{"Subnets":[]}'
    assert m.preview(s,d,f)['confirmation']!=a['confirmation']


@pytest.mark.parametrize('kind',['empty_vpc','wrong_scope','missing_cidr','duplicate','partial_scope','cancelled_page'])
def test_preview_rejects(kind):
    f,s,d=inputs(); op='describe-subnets'
    if kind=='empty_vpc':f['fixtures']['describe-vpcs'][0]['raw']=b'{"Vpcs":[]}'
    elif kind=='wrong_scope':f['fixtures'][op][0]['raw']=b'{"Subnets":[{"VpcId":"vpc-87654321","SubnetId":"subnet-12345678","CidrBlock":"10.0.1.0/24"}]}'
    elif kind=='missing_cidr':f['fixtures']['describe-vpcs'][0]['raw']=b'{"Vpcs":[{"VpcId":"vpc-12345678"}]}'
    elif kind=='duplicate':
        raw=json.loads(f['fixtures'][op][0]['raw']);raw['Subnets']*=2;f['fixtures'][op][0]['raw']=json.dumps(raw).encode()
    elif kind=='partial_scope':f=fixture();s=adapter.scope_from_job(f);d=adapter.review_scope(s)['scope_sha256']
    else:f['fixtures'][op][0]['cancelled']=True
    with pytest.raises((ValueError,m.PlanError)):m.preview(s,d,f)


def test_fixed_child_actual():
    f,s,d=inputs(); raw,_,summary,_=m._prepare(s,d,f)
    assert m._run_child(raw,summary)==summary


@pytest.mark.parametrize('kind',['wrong_summary','bad_json','stderr','nonzero','too_long','timeout','scratch'])
def test_child_failure(kind,monkeypatch):
    f,s,d=inputs(); raw,_,summary,_=m._prepare(s,d,f)
    def fake(raw,scratch,cancelled):
        if kind=='timeout':raise subprocess.TimeoutExpired('fixed',1)
        if kind=='scratch':(m.Path(scratch)/'leftover').write_text('fixture')
        out=m._encode(summary)
        if kind=='wrong_summary':out=m._encode(dict(summary,nodes=999))
        elif kind=='bad_json':out=b'not-json'
        elif kind=='too_long':out=b'x'*(m.MAX_REPLY+1)
        return subprocess.CompletedProcess('fixed',1 if kind=='nonzero' else 0,out,b'error' if kind=='stderr' else b'')
    monkeypatch.setattr(m,'_capture_child',fake)
    with pytest.raises(Exception):m._run_child(raw,summary)


@pytest.mark.parametrize('kind',['ok','wrong_confirm','cancel_before','bad_event','denied','uncertain','wrong_result','cancel_after','child_failure','cancel_during_child'])
def test_transaction(kind,monkeypatch):
    f,s,d=inputs(); p=m.preview(s,d,f); cancel=threading.Event(); calls=[]
    monkeypatch.setattr(m.os,'geteuid',lambda:1001)
    def execute(*args,**kwargs):
        calls.append('consume')
        if kind=='cancel_after':cancel.set()
        if kind in ('denied','uncertain'):return {'status':'OFFLINE_CONSUMPTION_NOT_CONFIRMED','authority_reply':kind.upper()}
        result=adapter.review_result(s,d,f)
        if kind=='wrong_result':result['result_sha256']='0'*64
        return {'status':'OFFLINE_CONSUMED_RESULT_REVIEWED','authority_reply':'CONSUMED','result':result}
    def child(raw,expected,cancelled):
        calls.append('child')
        if kind=='child_failure':raise ValueError('fixed failure')
        if kind=='cancel_during_child':cancel.set()
        return expected
    monkeypatch.setattr(execution,'execute',execute);monkeypatch.setattr(m,'_run_child',child)
    if kind=='cancel_before':cancel.set()
    a,b=socket.socketpair()
    try:
        r=m.execute_and_analyze(s,d,f,'0'*64 if kind=='wrong_confirm' else p['confirmation'],a,authority_uid=1002,cancelled=None if kind=='bad_event' else cancel)
        assert b.recv(1)==b'' and not r['retry_permitted'] and r['live_admission']=='DENIED'
        assert (r['summary'] is not None)==(kind=='ok')
        assert calls.count('consume')==(0 if kind in ('wrong_confirm','cancel_before','bad_event') else 1)
        assert calls.count('child')==(1 if kind in ('ok','child_failure','cancel_during_child') else 0)
    finally:b.close()
