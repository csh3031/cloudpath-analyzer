import copy
import pytest
from backend.iac.prediction_domain import evaluate_domain, _coverage, _network
from backend.iac.common_model import project_common_model
from test_iac_common_model import r
from test_plan_session import fixture, change, get, raw
from backend.iac.plan_adapter import load_plan

I='sha256-files-v1:'+'a'*64

def loaded(cidr='10.0.1.0/28', extra=(), **attrs):
    rs=[r('aws_vpc.a',cidr_block='10.0.0.0/16'),r('aws_subnet.a',vpc_id='${aws_vpc.a.id}',cidr_block=cidr),r('aws_instance.a',subnet_id='${aws_subnet.a.id}',**attrs),*extra]
    return rs,I,{'analysis_restricted':True,'iac_common_model':project_common_model(rs,source='TERRAFORM_HCL')}

def req(**kw):
    return dict(base_identity=I,resource='aws_instance.a',standard_aws_reservations=True,excluded_ipv4=[],cidrs=['10.0.1.0/28'],hypothesis=None)|kw

@pytest.mark.parametrize('cidrs,coverage,hits',[(['10.0.1.0/28'],'ALL',11),([], 'NONE',0),(['10.0.1.0/30'],'NONE',0),(['10.0.1.4/30'],'SPLIT_ENVELOPE',4),(['10.0.1.4/30','10.0.1.4/31'],'SPLIT_ENVELOPE',4),(['10.0.1.0/29','10.0.1.8/29'],'ALL',11)])
def test_domain_union(cidrs,coverage,hits):
    x=loaded();before=copy.deepcopy(x);a=evaluate_domain(x,req(cidrs=cidrs))
    assert (a['candidate_count'],a['matching_count'],a['conditional_cidr_coverage'])==(11,hits,coverage)
    assert a['feasible_predicate']=='UNKNOWN' and a['connectivity_status']=='NOT_EVALUATED' and a['input_analysis_restricted'] and x==before

@pytest.mark.parametrize('ip,expected',[('10.0.1.0','REJECTED'),('10.0.1.3','REJECTED'),('10.0.1.4','HYPOTHETICAL_CANDIDATE_ONLY'),('10.0.1.14','HYPOTHETICAL_CANDIDATE_ONLY'),('10.0.1.15','REJECTED'),('10.0.2.4','REJECTED')])
def test_hypothesis_reserved(ip,expected):
    a=evaluate_domain(loaded(),req(hypothesis={'ipv4':ip,'approved':True}))
    assert a['hypothesis']['status']==expected and a['hypothesis']['applied'] is False and a['hypothesis']['uniqueness']=='NOT_ESTABLISHED'

@pytest.mark.parametrize('changes',[{'base_identity':'sha256-files-v1:'+'b'*64},{'hypothesis':{'ipv4':'10.0.1.4','approved':False}},{'hypothesis':{'ipv4':'::1','approved':True}},{'cidrs':['10.0.1.1/24']},{'cidrs':['::/0']},{'excluded_ipv4':['10.0.2.4']},{'cidrs':['10.0.0.0/8']*257},{'standard_aws_reservations':1},{'resource':[]},{'cidrs':['1.2.3.4/255.255.255.255']}])
def test_reject_invalid(changes):
    with pytest.raises(ValueError):evaluate_domain(loaded(),req(**changes))

@pytest.mark.parametrize('attrs',[{'private_ip':'10.0.1.4'},{'private_ip':'${var.secret}'},{'provider':'aws.other'},{'network_interface':[]}])
def test_no_override(attrs):
    a=evaluate_domain(loaded(**attrs),req(hypothesis={'ipv4':'10.0.1.4','approved':True}))
    assert a['status']=='UNKNOWN' and a['hypothesis'] is None

def test_no_standard_assumption():
    a=evaluate_domain(loaded(),req(standard_aws_reservations=False));assert a['status']=='UNKNOWN' and a['candidate_count'] is None

def test_invalid_subnet_size():
    assert evaluate_domain(loaded('10.0.1.0/29'),req())['status']=='UNKNOWN'

def test_empty_no_vacuous_truth():
    a=evaluate_domain(loaded(),req(excluded_ipv4=[f'10.0.1.{n}' for n in range(4,15)]));assert a['candidate_count']==0 and a['conditional_cidr_coverage']=='UNKNOWN'

def test_visible_conflict_and_user_exclusion():
    other=r('aws_instance.b',subnet_id='${aws_subnet.a.id}',private_ip='10.0.1.4')
    a=evaluate_domain(loaded(extra=[other]),req(excluded_ipv4=['10.0.1.5'],hypothesis={'ipv4':'10.0.1.4','approved':True}))
    assert a['known_conflict_count']==1 and a['candidate_count']==9 and a['hypothesis']['status']=='REJECTED'

def test_unknown_other_evidence():
    other=r('aws_instance.b',subnet_id='${aws_subnet.a.id}',private_ip='${var.secret}')
    a=evaluate_domain(loaded(extra=[other]),req());assert a['unresolved_other_endpoint_evidence'] and 'var.secret' not in repr(a)

def test_duplicate_resource_rejected():
    x=loaded();x[0].append(copy.deepcopy(x[0][-1]));
    with pytest.raises(ValueError):evaluate_domain(x,req())

def test_stale_candidate_rejected():
    x=loaded();x[2]['iac_common_model']['address_constraints'][0]['cidr_envelope']='10.0.1.0/24';assert evaluate_domain(x,req())['status']=='UNKNOWN'

def test_large_domain_exact_arithmetic():
    a=evaluate_domain(loaded('10.0.0.0/16'),req(cidrs=['10.0.0.0/16']));assert a['candidate_count']==65531 and a['matching_count']==65531

def test_plan_parity_and_sensitive():
    d=fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True};x=load_plan(raw(d))
    a=evaluate_domain(x,req(base_identity=x[1],cidrs=['10.0.1.0/24']));assert a['candidate_count']==251 and a['conditional_cidr_coverage']=='ALL' and a['input_analysis_restricted']
    change(d,'aws_instance.a')['after_sensitive']={'private_ip':True};x=load_plan(raw(d));assert evaluate_domain(x,req(base_identity=x[1]))['status']=='UNKNOWN'


def test_cli_plan(tmp_path,capsys):
    import json
    from scripts.predict_ipv4_domain import main
    d=fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True};data=raw(d)
    f=tmp_path/'plan.json';f.write_bytes(data);q=tmp_path/'request.json';x=load_plan(data)
    q.write_text(json.dumps(req(base_identity=x[1],cidrs=['10.0.1.0/24'])))
    assert main(['--input',str(f),'--request',str(q)])==0
    assert json.loads(capsys.readouterr().out)['candidate_count']==251
    q.write_text(json.dumps(req(base_identity='SECRET')))
    assert main(['--input',str(f),'--request',str(q)])==1
    assert 'SECRET' not in capsys.readouterr().err
