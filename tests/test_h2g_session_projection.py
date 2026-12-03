import copy
import json
from dataclasses import replace
import pytest
from backend.iac.session_projection import compare_direct_sessions, prepare_session_resources, FLAGS
from test_iac_integration_clearance import pair
from test_plan_session import fixture, change, get
from test_web_analysis import payload
from scripts.serve_cloudpath import AnalysisApp


def request_data(**kw):
    return dict(source_resource='aws_instance.a',destination_resource='aws_instance.b',protocol='tcp',source_port=49152,destination_port=443,
                **{k:k!='assume_unmodified_default_nacl' for k in FLAGS}) | kw


@pytest.mark.parametrize('kw,status,verdict,blocker',[
    ({},'SAME_STATIC_SCENARIO_RESULT','REACHABLE',None),
    ({'destination_port':5432},'SAME_STATIC_SCENARIO_RESULT','BLOCKED','REQ04'),
    ({'source_port':49153},'SAME_STATIC_SCENARIO_RESULT','BLOCKED','RET02'),
    ({'complete_routing_config':False},'INCONCLUSIVE','UNKNOWN',None),
    ({'complete_config':False},'INCONCLUSIVE','UNKNOWN',None),
])
def test_session_comparison(monkeypatch,kw,status,verdict,blocker):
    h,p=pair(monkeypatch,implicit_hcl_local=True)
    before=copy.deepcopy((h,p));out=compare_direct_sessions(h,p,request_data(**kw))
    assert out['status']==status
    assert out['hcl']==out['plan']
    assert out['hcl']['prediction']==verdict and out['hcl']['first_blocker_step']==blocker
    assert out['effective_policy_equivalence']=='NOT_EVALUATED' and out['live_observation'] is False
    assert (h,p)==before
    for t,key in [(h,'hcl'),(p,'plan')]:
        app=AnalysisApp(*t); r=app.analyze(payload(app,**kw));assert r['predicted_connectivity']==out[key]['prediction']
    text=json.dumps(out);assert '10.0.' not in text and 'vpc-demo' not in text and '49152' not in text


def test_explicit_local_gap_is_visible(monkeypatch):
    h,p=pair(monkeypatch);out=compare_direct_sessions(h,p,request_data())
    assert out['status']=='DIFFERENT_PREDICTIONS'
    assert out['hcl']['prediction']=='UNKNOWN' and out['plan']['prediction']=='REACHABLE'
    assert out['hcl']['request_forwarding']['route_status']=='UNKNOWN'


@pytest.mark.parametrize('mask',['after_unknown','after_sensitive'])
def test_restricted_not_evaluated(monkeypatch,mask):
    d=fixture();change(d,'aws_instance.a')[mask]={'private_ip':True}
    h,p=pair(monkeypatch,d,implicit_hcl_local=True);out=compare_direct_sessions(h,p,request_data())
    assert out['status']=='NOT_COMPARABLE' and out['reason']=='INPUT_RESTRICTED' and out['hcl'] is out['plan'] is None


@pytest.mark.parametrize('variant',['missing','different_ip','multiple_ip','other_subnet','duplicate_address'])
def test_endpoint_identity(monkeypatch,variant):
    h,p=pair(monkeypatch,implicit_hcl_local=True);rs,identity,snapshot=h
    a=next(r for r in rs if r.id=='aws_instance.a');attrs=dict(a.attributes)
    if variant=='missing':rs=[r for r in rs if r.id!=a.id]
    elif variant=='duplicate_address':rs=[*rs,a]
    else:
        if variant=='different_ip':attrs['private_ip']='10.0.1.11'
        elif variant=='multiple_ip':attrs['private_ips']=['10.0.1.11']
        else:attrs.update(subnet_id='${aws_subnet.b.id}',private_ip='10.0.2.21')
        rs=[replace(r,attributes=attrs) if r.id==a.id else r for r in rs]
    if variant=='duplicate_address':
        with pytest.raises(ValueError):compare_direct_sessions((rs,identity,snapshot),p,request_data())
    else:
        out=compare_direct_sessions((rs,identity,snapshot),p,request_data());assert out['status']=='NOT_COMPARABLE' and out['reason']=='ENDPOINT_IDENTITY_NOT_ESTABLISHED'


@pytest.mark.parametrize('route',[[],[{'cidr_block':'10.0.0.0/16','gateway_id':'local','state':'blackhole'}],
    [{'cidr_block':'10.0.0.0/16','gateway_id':'local'},{'cidr_block':'0.0.0.0/0','gateway_id':'${aws_internet_gateway.a.id}'}],
    [{'cidr_block':'10.0.0.0/16','network_interface_id':'${aws_network_interface.a.id}'}],
    [{'cidr_block':'10.0.1.0/24','gateway_id':'local'}]])
def test_projection_does_not_discard_unvalidated_route(monkeypatch,route):
    _,p=pair(monkeypatch,implicit_hcl_local=True);rs,_,snapshot=p
    rs=[replace(r,attributes={**r.attributes,'route':route}) if r.id=='aws_route_table.main' else r for r in rs]
    with pytest.raises(ValueError,match='Uncertified'):prepare_session_resources(rs,snapshot)


def test_projection_does_not_mutate_display(monkeypatch):
    h,p=pair(monkeypatch);rs,_,s=p;before=copy.deepcopy(rs)
    projected=prepare_session_resources(rs,s)
    assert next(r for r in projected if r.id=='aws_route_table.main').attributes['route']==[]
    assert rs==before and next(r for r in rs if r.id=='aws_route_table.main').attributes['route']
    assert prepare_session_resources(h[0],h[2]) is h[0]


@pytest.mark.parametrize('kw',[{'source_port':True},{'destination_port':0},{'protocol':'icmp'},
    {'complete_config':1},{'destination_resource':'aws_instance.a'},{'extra':True}])
def test_invalid_session(monkeypatch,kw):
    h,p=pair(monkeypatch)
    with pytest.raises(ValueError):compare_direct_sessions(h,p,request_data(**kw))


def test_cli_session(monkeypatch,tmp_path,capsys):
    from scripts import compare_terraform_inputs as cli
    h,p=pair(monkeypatch,implicit_hcl_local=True);answers=iter((h,p))
    monkeypatch.setattr(cli,'load_snapshot',lambda *args,**kwargs:next(answers))
    a,b,c=[tmp_path/n for n in ('main.tf','plan.json','request.json')]
    a.write_text('fixture');b.write_text('{}');c.write_text(json.dumps(request_data()))
    assert cli.main(['--hcl',str(a),'--plan',str(b),'--session',str(c)])==0
    assert json.loads(capsys.readouterr().out)['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT'
