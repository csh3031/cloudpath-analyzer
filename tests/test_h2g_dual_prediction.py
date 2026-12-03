"""Explicit joint hypotheses, never allocation or actual communication."""
import copy
import json
from dataclasses import replace
import pytest
from backend.iac.prediction_session import evaluate_hypothetical_session
from backend.iac.common_model import project_common_model
from test_h2g_prediction_session import model, request
from test_h2g_session_projection import request_data
from test_iac_common_model import r


def both(monkeypatch):
    rs,i,s = model(monkeypatch)
    rs=[replace(x,attributes={k:v for k,v in x.attributes.items() if k!='private_ip'}) if x.id=='aws_instance.b' else x for x in rs]
    return rs,i,{**s,'iac_common_model':project_common_model(rs,source='TERRAFORM_HCL')}


def query(x, **kw):
    return {'domains':[request(x,'a')['domain'],request(x,'b')['domain']], 'session':request_data(**kw)}


@pytest.mark.parametrize('kw,pred,blocker', [({},'REACHABLE',None),({'destination_port':5432},'BLOCKED','REQ04'),({'source_port':49153},'BLOCKED','RET02'),({'complete_config':False},'UNKNOWN',None),({'complete_nacl_config':False},'UNKNOWN',None),({'complete_routing_config':False},'UNKNOWN',None),({'assume_direct_private':False},'UNKNOWN',None)])
def test_joint(monkeypatch,kw,pred,blocker):
    x=both(monkeypatch);before=copy.deepcopy(x);a=evaluate_hypothetical_session(x,query(x,**kw))
    assert a['schema']=='cloudpath-hypothetical-session-v2' and a['status']=='HYPOTHETICAL_STATIC_EVALUATION'
    assert a['hypothetical_session']['prediction']==pred and a['hypothetical_session']['first_blocker_step']==blocker
    assert a['allocation_status']=='NOT_VERIFIED' and a['connectivity_status']=='NOT_EVALUATED' and a['feasible_predicate']=='UNKNOWN'
    assert a['live_observation'] is False and x==before and '10.0.' not in json.dumps(a)
    assert all(d['hypothesis']['applied'] is False for d in a['domains'])


@pytest.mark.parametrize('side,ip',[(0,'10.0.1.3'),(1,'10.0.2.255'),(0,'10.0.2.20'),(1,'10.0.1.10')])
def test_bad_candidate(monkeypatch,side,ip):
    x=both(monkeypatch);q=query(x);q['domains'][side]['hypothesis']['ipv4']=ip
    a=evaluate_hypothetical_session(x,q);assert a['reason']=='HYPOTHESIS_NOT_ADMITTED' and a['hypothetical_session'] is None


@pytest.mark.parametrize('variant',['duplicate','wrong_endpoint','one','three','unapproved','stale','mixed','nonlist'])
def test_bad_request(monkeypatch,variant):
    x=both(monkeypatch);q=query(x)
    if variant=='duplicate':q['domains'][1]=q['domains'][0]
    elif variant=='wrong_endpoint':q['domains'][1]['resource']='aws_instance.c'
    elif variant=='one':q['domains'].pop()
    elif variant=='three':q['domains'].append(q['domains'][0])
    elif variant=='unapproved':q['domains'][1]['hypothesis']['approved']=False
    elif variant=='stale':q['domains'][0]['base_identity']='sha256-files-v1:'+'b'*64
    elif variant=='mixed':q['domain']=q['domains'][0]
    else:q['domains']={}
    with pytest.raises(ValueError):evaluate_hypothetical_session(x,q)


def test_reverse_domain_order(monkeypatch):
    x=both(monkeypatch);q=query(x);a=evaluate_hypothetical_session(x,q);q['domains'].reverse();b=evaluate_hypothetical_session(x,q)
    assert a['hypothetical_session']==b['hypothetical_session'] and a['request_sha256']!=b['request_sha256']


def test_restricted(monkeypatch):
    x=both(monkeypatch);x[2]['analysis_restricted']=True
    assert evaluate_hypothetical_session(x,query(x))['reason']=='INPUT_RESTRICTED'


def test_existing_ip_not_overwritten(monkeypatch):
    x=model(monkeypatch);a=evaluate_hypothetical_session(x,query(x));assert a['reason']=='HYPOTHESIS_NOT_ADMITTED'


def test_duplicate_candidate_in_same_subnet(monkeypatch):
    x=both(monkeypatch);x[0][:]=[replace(a,attributes={**a.attributes,'subnet_id':'${aws_subnet.a.id}'}) if a.id=='aws_instance.b' else a for a in x[0]];x[2]['iac_common_model']=project_common_model(x[0],source='TERRAFORM_HCL')
    q=query(x);q['domains'][1]['hypothesis']['ipv4']='10.0.1.10';assert evaluate_hypothetical_session(x,q)['reason']=='VISIBLE_ADDRESS_CONFLICT'


def test_visible_other_eni(monkeypatch):
    x=both(monkeypatch);x[0].append(r('aws_network_interface.c',subnet_id='${aws_subnet.a.id}',private_ips=['10.0.2.20']))
    assert evaluate_hypothetical_session(x,query(x))['reason']=='VISIBLE_ADDRESS_CONFLICT'


@pytest.mark.parametrize('side,attrs', [('a',{'private_ips':['10.0.1.11']}),('b',{'region':'us-east-2'}),('b',{'secondary_private_ips':['10.0.2.21']})])
def test_ambiguous_endpoint(monkeypatch,side,attrs):
    x=both(monkeypatch);x[0][:]=[replace(a,attributes={**a.attributes,**attrs}) if a.id=='aws_instance.'+side else a for a in x[0]]
    assert evaluate_hypothetical_session(x,query(x))['reason']=='ENDPOINT_OVERRIDE_NOT_SUPPORTED'


def test_cli(monkeypatch,tmp_path,capsys):
    from scripts import predict_ipv4_domain as cli
    x=both(monkeypatch);monkeypatch.setattr(cli,'load_snapshot',lambda *a,**kw:x)
    f=tmp_path/'main.tf';f.write_text('fixture');q=tmp_path/'req.json';q.write_text(json.dumps(query(x)))
    assert cli.main(['--input',str(f),'--request',str(q),'--session'])==0
    assert json.loads(capsys.readouterr().out)['hypothetical_session']['prediction']=='REACHABLE'


def test_cross_vpc_pair_not_admitted(monkeypatch):
    x=both(monkeypatch)
    x[0].append(r('aws_vpc.other',cidr_block='10.0.0.0/16'))
    x[0][:]=[replace(a,attributes={**a.attributes,'vpc_id':'${aws_vpc.other.id}'}) if a.id=='aws_subnet.b' else a for a in x[0]]
    x[2]['iac_common_model']=project_common_model(x[0],source='TERRAFORM_HCL')
    assert evaluate_hypothetical_session(x,query(x))['reason']=='PROJECTED_ENDPOINT_IDENTITY_NOT_ESTABLISHED'


def test_pair_hypothesis_cidr_policy_difference(monkeypatch):
    x=both(monkeypatch)
    x[0][:]=[replace(a,attributes={**a.attributes,'ingress':[{'protocol':'tcp','from_port':443,'to_port':443,'cidr_blocks':['10.0.1.8/30']}]}) if a.id=='aws_security_group.b' else a for a in x[0]]
    q=query(x);a=evaluate_hypothetical_session(x,q)
    q['domains'][0]['hypothesis']['ipv4']='10.0.1.12';b=evaluate_hypothetical_session(x,q)
    assert a['hypothetical_session']['prediction']=='REACHABLE'
    assert b['hypothetical_session']['prediction']=='BLOCKED' and b['hypothetical_session']['first_blocker_step']=='REQ05'


def test_missing_hypothesis(monkeypatch):
    x=both(monkeypatch);q=query(x);q['domains'][0]['hypothesis']=None
    assert evaluate_hypothetical_session(x,q)['reason']=='HYPOTHESIS_NOT_ADMITTED'
