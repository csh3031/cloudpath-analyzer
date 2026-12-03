import copy
import hashlib
import json
import os
import pytest
from scripts import collector_offline_job as job, collector_approval_authority as authority
from scripts import collector_plan as plan, collector_transport_contract as transport
from test_collector_session_contract import fixture, uses
from test_collector_request_contract import page


def test_full_chain():
    f=fixture(list(plan.OPERATIONS)); before=copy.deepcopy(f); r=job.review(f)
    assert r==job.review(f) and f==before
    assert r['completed_operations']==r['reviewed_attempts']==9
    assert len(r['job_sha256'])==64 and r['live_admission']=='DENIED' and not r['actual_dispatch']
    assert 'vpc-' not in str(r) and 'synthetic-alpha' not in str(r)
    assert r['status']=='OFFLINE_JOB_REVIEWED_NOT_APPROVED'


def test_multi_page():
    f=fixture(); op='describe-subnets'; f['fixtures'][op]=[page(f,op,next_token='x',outcome='MORE'),page(f,op,token='x')]; f['intents'][op].append(transport.expected_transport(f['plan'])); uses(f)
    assert job.review(f)['reviewed_attempts']==2


@pytest.mark.parametrize('kind',['raw','elapsed','policy_order','lease','caller'])
def test_changed_binding(kind):
    f=fixture(list(plan.OPERATIONS)); old=job.review(f)['job_sha256']; op='describe-subnets'
    if kind=='raw': f['fixtures'][op][0]['raw']=b'{"Subnets":[]}'
    elif kind=='elapsed': f['fixtures'][op][0]['elapsed_ms']=2; uses(f)
    elif kind=='policy_order': f['policy']['Statement'][0]['Action'].reverse()
    elif kind=='lease':
        from test_collector_session_contract import bind
        f['lease']['lease_id']='synthetic-beta'; uses(bind(f))
    else:
        from test_collector_session_contract import bind
        f['caller']['arn']=f['caller']['arn'].replace('/session','/other-session'); bind(f)
    assert job.review(f)['job_sha256']!=old
    with pytest.raises(plan.PlanError,match='BOUND_JOB_CHANGED'): job.approval_request('CONSUME',f,old)


@pytest.mark.parametrize('kind',['missing','extra','live','wrong_scope','tls','lease','cancel','incomplete','wrong_confirmation','bad_action'])
def test_rejected(kind):
    f=fixture(); d=job.review(f)['job_sha256']; action='ISSUE'; op='describe-subnets'
    if kind=='missing': del f['lease']
    elif kind=='extra': f['uid']=1
    elif kind=='live': f['plan']['mode']='LIVE'
    elif kind=='wrong_scope': f['fixtures'][op][0]['request']['filters'][0]['values']=['vpc-87654321']
    elif kind=='tls': f['intents'][op][0]['verify_tls']=False
    elif kind=='lease': f['lease']['persist']=True
    elif kind=='cancel': f['fixtures'][op][0]['cancelled']=True
    elif kind=='incomplete': f['fixtures'][op]=[]; f['intents'][op]=[]; uses(f)
    elif kind=='wrong_confirmation': d='0'*64
    else: action='RUN'
    with pytest.raises(plan.PlanError): job.approval_request(action,f,d)


def test_legacy_digest_preserved():
    old='a'*32
    assert authority.plan_digest(old)==hashlib.sha256(authority.canonical({'job':old,'purpose':'OFFLINE_SYNTHETIC_APPROVAL_ONLY','dispatch':False})).hexdigest()
    assert authority.plan_digest('a'*64)!=authority.plan_digest(old)


@pytest.fixture
def state(tmp_path):
    root=tmp_path/'authority';root.mkdir(mode=0o700)
    roles=dict(zip(authority.ROLES,[i for i in range(51001,51006) if i!=os.geteuid()][:3]))
    authority.initialize(root,roles)
    return root,roles


def call(state, role, action, f):
    root,roles=state; d=job.review(f)['job_sha256']
    # Deliberately domain-level simulation, not a peer-UID OS measurement.
    return authority.transition(root,roles,roles[role],job.approval_request(action,f,d))


def test_authority_integration(state):
    f=fixture()
    assert call(state,'analyzer','ISSUE',f)=='DENIED'
    assert call(state,'worker','CONSUME',f)=='DENIED'
    assert call(state,'operator','ISSUE',f)=='READY'
    assert call(state,'operator','CONSUME',f)=='DENIED'
    changed=copy.deepcopy(f);changed['fixtures']['describe-subnets'][0]['raw']=b'{"Subnets":[]}'
    assert call(state,'worker','CONSUME',changed)=='DENIED'
    assert call(state,'worker','CONSUME',f)=='CONSUMED'
    assert call(state,'worker','CONSUME',f)=='DENIED'
    assert call(state,'operator','ISSUE',f)=='DENIED'


def test_revoked_job(state):
    f=fixture(); assert call(state,'operator','ISSUE',f)=='READY'
    assert call(state,'operator','REVOKE',f)=='REVOKED'
    assert call(state,'worker','CONSUME',f)=='DENIED'
    assert call(state,'operator','ISSUE',f)=='DENIED'
