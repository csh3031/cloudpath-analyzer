import copy
import pytest
from scripts import collector_transport_contract as transport
from scripts import collector_plan as plan
from scripts import collector_authorization_contract as auth
from test_collector_request_contract import fixture, page


def setup(ops=None):
    f=fixture(ops)
    f['transport_confirmed_digest']=transport.contract_digest(f['plan'],f['role'],f['policy'])
    f['intents']={k:[transport.expected_transport(f['plan']) for _ in v] for k,v in f['fixtures'].items()}
    return f


def test_complete():
    f=setup(list(plan.OPERATIONS)); before=copy.deepcopy(f); r=transport.review(**f)
    assert r['status']=='SYNTHETIC_TRANSPORT_CHAIN_CONSISTENT' and r['reviewed_intents']==9
    assert r['live_admission']=='DENIED' and not r['actual_dispatch'] and f==before
    assert all(r[k]=='NOT_VERIFIED' for k in ('dns','tls','effective_egress','effective_permissions'))
    assert 'amazonaws.com' not in str(r) and '000000000000' not in str(r)


def test_catalogue():
    assert len(transport.REGIONS)==34
    for region in transport.REGIONS:
        p=fixture()['plan'];p['region']=region
        assert transport.expected_transport(p)['endpoint']=='https://ec2.'+region+'.amazonaws.com'


@pytest.mark.parametrize('kind',['unreviewed','gov','china','global','wrong_region','http','port','ip','suffix','userinfo','path','query','fragment','trailing_dot','case','alternate','proxy','redirect','tls','override','ambient','service','signing_region','bool_port','int_tls','extra','missing','missing_intent','extra_intent','unknown_op','bad_digest','wrong_request','more_pages'])
def test_reject(kind):
    f=setup(); op='describe-subnets'; e=f['intents'][op][0]
    h=e['endpoint']
    if kind in ('unreviewed','gov','china'):
        f['plan']['region']={'unreviewed':'ap-northeast-99','gov':'us-gov-west-1','china':'cn-north-1'}[kind]
    elif kind in ('global','wrong_region','http','ip','suffix','userinfo','path','query','fragment','trailing_dot','case','alternate'):
        e['endpoint']={'global':'https://ec2.amazonaws.com','wrong_region':'https://ec2.us-east-1.amazonaws.com','http':h.replace('https','http'),'ip':'https://127.0.0.1','suffix':h+'.invalid','userinfo':h+'@example.invalid','path':h+'/','query':h+'?x=1','fragment':h+'#x','trailing_dot':h+'.','case':h.upper(),'alternate':'https://ec2.ap-northeast-2.api.aws'}[kind]
    elif kind=='port':e['port']=444
    elif kind in ('proxy','redirect','override','ambient'):e[{'proxy':'proxy','redirect':'redirects','override':'endpoint_override','ambient':'ambient_config'}[kind]]=True
    elif kind=='tls':e['verify_tls']=False
    elif kind=='service':e['signing_service']='sts'
    elif kind=='signing_region':e['signing_region']='us-east-1'
    elif kind=='bool_port':e['port']=True
    elif kind=='int_tls':e['verify_tls']=1
    elif kind=='extra':e['extra']='x'
    elif kind=='missing':del e['port']
    elif kind=='missing_intent':f['intents'][op].clear()
    elif kind=='extra_intent':f['intents'][op].append(copy.deepcopy(e))
    elif kind=='unknown_op':f['intents']['describe-vpcs']=[]
    elif kind=='bad_digest':f['transport_confirmed_digest']='0'*64
    elif kind=='wrong_request':f['fixtures'][op][0]['request']['region']='us-east-1'
    else:f['fixtures'][op].append(page(f,op))
    with pytest.raises(plan.PlanError):transport.review(**f)


def test_complete_pagination():
    f=setup(); op='describe-subnets'; f['fixtures'][op]=[page(f,op,next_token='x',outcome='MORE'),page(f,op,token='x')]
    f['intents'][op].append(transport.expected_transport(f['plan']))
    assert transport.review(**f)['reviewed_intents']==2


def test_incomplete():
    f=setup(); op='describe-subnets';f['fixtures'][op]=[page(f,op,next_token='x',outcome='MORE')]
    assert transport.review(**f)['status']=='SYNTHETIC_TRANSPORT_CHAIN_INCOMPLETE'


def test_digest_binds_region_and_role():
    f=setup();p=f['plan'];policy=f['policy'];first=f['transport_confirmed_digest']
    assert transport.contract_digest(p,'different-role',policy)!=first
    p['region']='us-east-1';policy['Statement'][0]['Condition']['StringEquals']['aws:RequestedRegion']='us-east-1'
    assert transport.contract_digest(p,f['role'],policy)!=first
