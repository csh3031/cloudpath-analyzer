import copy
import json
from dataclasses import replace
import pytest
from backend.iac.prediction_session import evaluate_hypothetical_session
from backend.iac.common_model import project_common_model
from backend.iac.plan_adapter import load_plan
from test_iac_integration_clearance import pair
from test_plan_session import fixture, change, raw
from test_h2g_session_projection import request_data
from test_h2g_prediction_domain import req


def model(monkeypatch, missing='a', implicit=True):
    rs,i,s = pair(monkeypatch,implicit_hcl_local=implicit)[0]
    rid = 'aws_instance.'+missing
    rs=[replace(r,attributes={k:v for k,v in r.attributes.items() if k!='private_ip'}) if r.id==rid else r for r in rs]
    s={**s,'iac_common_model':project_common_model(rs,source='TERRAFORM_HCL')}
    assert s['analysis_restricted'] is False
    return rs,i,s


def request(x,missing='a',ip=None,**kw):
    rid='aws_instance.'+missing
    return {'domain':req(base_identity=x[1],resource=rid,cidrs=[],hypothesis={'ipv4':ip or ('10.0.1.10' if missing=='a' else '10.0.2.20'),'approved':True}), 'session':request_data(**kw)}


@pytest.mark.parametrize('side,kw,verdict,blocker', [
    ('a',{},'REACHABLE',None),('b',{},'REACHABLE',None),
    ('a',{'destination_port':5432},'BLOCKED','REQ04'),
    ('b',{'source_port':49153},'BLOCKED','RET02'),
    ('a',{'complete_config':False},'UNKNOWN',None),
    ('a',{'complete_routing_config':False},'UNKNOWN',None),
    ('a',{'complete_nacl_config':False},'UNKNOWN',None),
    ('a',{'assume_direct_private':False},'UNKNOWN',None)])
def test_session(monkeypatch,side,kw,verdict,blocker):
    x=model(monkeypatch,side); before=copy.deepcopy(x)
    a=evaluate_hypothetical_session(x,request(x,side,**kw))
    assert a['status']=='HYPOTHETICAL_STATIC_EVALUATION'
    assert a['hypothetical_session']['prediction']==verdict
    assert a['hypothetical_session']['first_blocker_step']==blocker
    assert a['connectivity_status']=='NOT_EVALUATED' and a['allocation_status']=='NOT_VERIFIED'
    assert a['feasible_predicate']=='UNKNOWN' and not a['live_observation'] and x==before
    assert '10.0.' not in json.dumps(a) # no raw hypothesis or policy data in report


@pytest.mark.parametrize('ip',['10.0.1.3','10.0.1.255','10.0.2.20'])
def test_rejected_address(monkeypatch,ip):
    x=model(monkeypatch);a=evaluate_hypothetical_session(x,request(x,ip=ip));assert a['reason']=='HYPOTHESIS_NOT_ADMITTED' and a['hypothetical_session'] is None


def test_restricted(monkeypatch):
    x=model(monkeypatch);x[2]['analysis_restricted']=True
    a=evaluate_hypothetical_session(x,request(x));assert a['reason']=='INPUT_RESTRICTED'


def test_plan_restricted():
    d=fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True};x=load_plan(raw(d));assert evaluate_hypothetical_session(x,request(x))['reason']=='INPUT_RESTRICTED'


def test_explicit_local_still_unknown(monkeypatch):
    x=model(monkeypatch,implicit=False);a=evaluate_hypothetical_session(x,request(x));assert a['hypothetical_session']['prediction']=='UNKNOWN'


@pytest.mark.parametrize('kw',[{'private_ips':['10.0.1.11']},{'secondary_private_ips':['10.0.1.11']},{'region':'us-east-2'}])
def test_no_override(monkeypatch,kw):
    x=model(monkeypatch);x[0][:]=[replace(r,attributes={**r.attributes,**kw}) if r.id=='aws_instance.a' else r for r in x[0]]
    a=evaluate_hypothetical_session(x,request(x));assert a['reason']=='ENDPOINT_OVERRIDE_NOT_SUPPORTED'


def test_peer_missing(monkeypatch):
    x=model(monkeypatch);x[0][:]=[replace(r,attributes={k:v for k,v in r.attributes.items() if k!='private_ip'}) if r.id=='aws_instance.b' else r for r in x[0]]
    a=evaluate_hypothetical_session(x,request(x));assert a['reason']=='PEER_IDENTITY_NOT_ESTABLISHED'


@pytest.mark.parametrize('kw',[{'source_port':True},{'destination_port':0},{'protocol':'icmp'},{'complete_config':1},{'destination_resource':'aws_instance.a'}])
def test_bad_session(monkeypatch,kw):
    x=model(monkeypatch)
    with pytest.raises(ValueError):evaluate_hypothetical_session(x,request(x,**kw))


def test_cli(monkeypatch,tmp_path,capsys):
    from scripts import predict_ipv4_domain as cli
    x=model(monkeypatch);monkeypatch.setattr(cli,'load_snapshot',lambda *a,**kw:x)
    f=tmp_path/'main.tf';f.write_text('fixture');q=tmp_path/'request.json';q.write_text(json.dumps(request(x)))
    assert cli.main(['--input',str(f),'--request',str(q),'--session'])==0
    assert json.loads(capsys.readouterr().out)['hypothetical_session']['prediction']=='REACHABLE'


def test_auto_extracted_sg_changes_with_hypothesis(monkeypatch):
    x=model(monkeypatch)
    # The same attached destination SG has a narrow source CIDR. No asserted
    # rule lists are passed by the caller; the actual analyzer follows links.
    x[0][:]=[replace(r,attributes={**r.attributes,'ingress':[{'protocol':'tcp','from_port':443,'to_port':443,'cidr_blocks':['10.0.1.8/30']}]}) if r.id=='aws_security_group.b' else r for r in x[0]]
    a=evaluate_hypothetical_session(x,request(x,ip='10.0.1.10'))
    b=evaluate_hypothetical_session(x,request(x,ip='10.0.1.12'))
    assert a['hypothetical_session']['prediction']=='REACHABLE'
    assert b['hypothetical_session']['prediction']=='BLOCKED' and b['hypothetical_session']['first_blocker_step']=='REQ05'


def test_detached_sg_never_assumed(monkeypatch):
    x=model(monkeypatch);x[0][:]=[replace(r,attributes={**r.attributes,'vpc_security_group_ids':['${aws_security_group.missing.id}']}) if r.id=='aws_instance.b' else r for r in x[0]]
    a=evaluate_hypothetical_session(x,request(x));assert a['hypothetical_session']['prediction']=='UNKNOWN'


def test_unapproved_and_stale_identity(monkeypatch):
    x=model(monkeypatch);q=request(x);q['domain']['hypothesis']['approved']=False
    with pytest.raises(ValueError):evaluate_hypothetical_session(x,q)
    q=request(x);q['domain']['base_identity']='sha256-files-v1:'+'b'*64
    with pytest.raises(ValueError):evaluate_hypothetical_session(x,q)


def test_visible_conflict_other_subnet(monkeypatch):
    from test_iac_common_model import r
    x=model(monkeypatch);x[0].append(r('aws_network_interface.c',subnet_id='${aws_subnet.b.id}',private_ips=['10.0.1.10']))
    assert evaluate_hypothetical_session(x,request(x))['reason']=='VISIBLE_ADDRESS_CONFLICT'


def test_peer_provider_rejected(monkeypatch):
    x=model(monkeypatch);x[0][:]=[replace(r,attributes={**r.attributes,'region':'us-east-2'}) if r.id=='aws_instance.b' else r for r in x[0]]
    assert evaluate_hypothetical_session(x,request(x))['reason']=='PEER_IDENTITY_NOT_ESTABLISHED'


def test_original_normal_analysis_not_promoted(monkeypatch):
    from scripts.serve_cloudpath import AnalysisApp
    from test_web_analysis import payload
    x=model(monkeypatch);app=AnalysisApp(*x);q=payload(app)
    with pytest.raises(ValueError,match='Invalid endpoint selection'):app.analyze(q)
    assert evaluate_hypothetical_session(x,request(x))['hypothetical_session']['prediction']=='REACHABLE'
    with pytest.raises(ValueError,match='Invalid endpoint selection'):app.analyze(q)
