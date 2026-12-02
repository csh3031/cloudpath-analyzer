import copy
import pytest
from scripts import collector_session_contract as session
from scripts import collector_plan as plan
from scripts import collector_transport_contract as transport
from test_collector_transport_contract import setup
from test_collector_request_contract import page


def bind(f):
    f['session_confirmed_digest']=session.contract_digest(f['plan'],f['receipt'],f['role'],f['policy'],f['caller'],f['lease'])
    return f


def fixture(ops=None):
    f=setup(ops)
    f['lease']=dict(mode='MOCK_ONLY',lease_id='synthetic-alpha',issued_at=1000,expires_at=1090,
                    source='SYNTHETIC_METADATA_ONLY',refresh=False,persist=False)
    return uses(bind(f))


def uses(f):
    t=f['start']*1000; f['uses']={}
    for op in f['plan']['operations']:
        if op not in f['fixtures']:continue
        f['uses'][op]=[]
        for p in f['fixtures'][op]:
            end=t+p['elapsed_ms'];f['uses'][op].append(dict(mode='MOCK_ONLY',lease_id=f['lease']['lease_id'],start_ms=t,end_ms=end));t=end
    return f


def test_complete():
    f=fixture(list(plan.OPERATIONS)); before=copy.deepcopy(f); r=session.review(**f)
    assert r['status']=='SYNTHETIC_SESSION_CHAIN_CONSISTENT' and r['reviewed_uses']==9
    assert r['credential_material']=='NOT_USED' and r['live_admission']=='DENIED' and not r['actual_dispatch']
    assert all(r[k]=='NOT_VERIFIED' for k in ('credential_erasure','session_revocation','trusted_clock','durable_replay','effective_permissions'))
    assert f==before and 'synthetic-alpha' not in str(r) and '000000000000' not in str(r)


def test_multi_page():
    f=fixture();op='describe-subnets';f['fixtures'][op]=[page(f,op,next_token='x',outcome='MORE'),page(f,op,token='x')];f['intents'][op].append(transport.expected_transport(f['plan']));uses(f)
    assert session.review(**f)['reviewed_uses']==2


def test_incomplete():
    f=fixture();op='describe-subnets';f['fixtures'][op]=[page(f,op,next_token='x',outcome='MORE')];uses(f)
    assert session.review(**f)['status']=='SYNTHETIC_SESSION_CHAIN_INCOMPLETE'


@pytest.mark.parametrize('kind',['live','real_source','id','refresh','persist','extra_lease','missing_lease','issued_before','expires_after','zero_window','bool_time','future','expired_start','exact_expiry','over_expiry','wrong_digest','changed_caller','changed_receipt','missing_use','extra_use','extra_op','wrong_mode','wrong_lease','extra_field','missing_field','wrong_start','wrong_end','bool_ms','wrong_transport','wrong_vpc'])
def test_reject(kind):
    f=fixture();l=f['lease'];op='describe-subnets';u=f['uses'][op][0]
    if kind=='live':l['mode']='LIVE'
    elif kind=='real_source':l['source']='REAL'
    elif kind=='id':l['lease_id']='other'
    elif kind=='refresh':l['refresh']=True
    elif kind=='persist':l['persist']=True
    elif kind=='extra_lease':l['secret']='synthetic'
    elif kind=='missing_lease':del l['source']
    elif kind=='issued_before':l['issued_at']=999
    elif kind=='expires_after':l['expires_at']=1101
    elif kind=='zero_window':l['expires_at']=1000
    elif kind=='bool_time':l['issued_at']=True
    elif kind=='future':l['issued_at']=1002;bind(f)
    elif kind=='expired_start':f['start']=1090;uses(f)
    elif kind in ('exact_expiry','over_expiry'):f['fixtures'][op][0]['elapsed_ms']=89000+(kind=='over_expiry');uses(f)
    elif kind=='wrong_digest':f['session_confirmed_digest']='0'*64
    elif kind=='changed_caller':f['caller']['arn']=f['caller']['arn'].replace('/session','/other-session')
    elif kind=='changed_receipt':f['receipt']['approved_at']=999
    elif kind=='missing_use':f['uses'][op].clear()
    elif kind=='extra_use':f['uses'][op].append(copy.deepcopy(u))
    elif kind=='extra_op':f['uses']['describe-vpcs']=[]
    elif kind=='wrong_mode':u['mode']='LIVE'
    elif kind=='wrong_lease':u['lease_id']='synthetic-beta'
    elif kind=='extra_field':u['secret']='synthetic'
    elif kind=='missing_field':del u['end_ms']
    elif kind=='wrong_start':u['start_ms']+=1
    elif kind=='wrong_end':u['end_ms']+=1
    elif kind=='bool_ms':u['start_ms']=True
    elif kind=='wrong_transport':f['intents'][op][0]['verify_tls']=False
    elif kind=='wrong_vpc':f['fixtures'][op][0]['request']['filters'][0]['values']=['vpc-87654321']
    with pytest.raises(plan.PlanError):session.review(**f)


def test_last_millisecond():
    f=fixture();f['fixtures']['describe-subnets'][0]['elapsed_ms']=88999;uses(f)
    assert session.review(**f)['status']=='SYNTHETIC_SESSION_CHAIN_CONSISTENT'


def test_no_fixtures():
    f=fixture();f['fixtures']={};f['intents']={};f['uses']={}
    assert session.review(**f)['status']=='SYNTHETIC_SESSION_CHAIN_INCOMPLETE'
