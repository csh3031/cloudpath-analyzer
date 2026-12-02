import copy
import json
import pytest
from scripts import collector_request_contract as req
from scripts import collector_plan as plan
from scripts import collector_authorization_contract as auth
from backend.aws.snapshot import OPERATIONS


def fixture(ops=None):
    ops=ops or ['describe-subnets']
    p=dict(schema=plan.SCHEMA,mode='MOCK_ONLY',partition='aws',account='000000000000',region='ap-northeast-2',vpc_id='vpc-12345678',operations=ops,max_attempts=90,expires_at=1100)
    role='synthetic-role'; pol={'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':auth._actions(p),'Resource':'*','Condition':{'StringEquals':{'aws:RequestedRegion':p['region']}}}]}
    f=dict(plan=p,receipt=plan.record_mock_approval(p,plan.plan_digest(p),1000),identity={k:p[k] for k in ('mode','account','partition','region')},start=1001,role=role,policy=pol,confirmed_digest=auth.contract_digest(p,role,pol),caller={'mode':'MOCK_ONLY','account':p['account'],'arn':'arn:aws:sts::000000000000:assumed-role/synthetic-role/session'},fixtures={})
    for op in ops:f['fixtures'][op]=[page(f,op)]
    return f


def page(f,op,token=None,next_token=None,outcome='DONE'):
    p=f['plan'];g,flt=OPERATIONS[op]; q=dict(mode='MOCK_ONLY',operation=op,region=p['region'],account=p['account'],filters=[{'name':flt,'values':[p['vpc_id']]}])
    if token is not None:q['continuation']=token
    body={g:[]}
    if next_token is not None:body['NextToken']=next_token
    return dict(request=q,outcome=outcome,elapsed_ms=1,cancelled=False,raw=json.dumps(body).encode() if outcome in ('MORE','DONE') else None)


@pytest.mark.parametrize('op',list(plan.OPERATIONS))
def test_exact_operation(op):
    o=req.review(**fixture([op]));assert o['status']=='SYNTHETIC_REQUEST_CHAIN_CONSISTENT' and o['live_admission']=='DENIED' and not o['actual_dispatch']


def test_all_ops():
    f=fixture(list(plan.OPERATIONS));before=copy.deepcopy(f);o=req.review(**f);assert o['completed_operations']==9 and f==before
    assert 'vpc-' not in str(o) and '000000000000' not in str(o)


def test_pages():
    f=fixture();op=f['plan']['operations'][0];f['fixtures'][op]=[page(f,op,next_token='synthetic-secret',outcome='MORE'),page(f,op,token='synthetic-secret')];o=req.review(**f);assert o['reviewed_attempts']==2 and o['status']=='SYNTHETIC_REQUEST_CHAIN_CONSISTENT' and 'synthetic-secret' not in str(o)


@pytest.mark.parametrize('kind',['wrong_vpc','wildcard','extra_value','no_filter','extra_filter','wrong_filter','account','region','operation','mode','endpoint','extra_param','first_token','missing_token','wrong_token','repeated_token','surplus','outcome_token','response_vpc','response_missing','error_body','unapproved_op','auth_digest'])
def test_reject(kind):
    f=fixture();op=f['plan']['operations'][0];pages=f['fixtures'][op];p=pages[0];q=p['request'];fil=q['filters'][0]
    if kind=='wrong_vpc':fil['values']=['vpc-87654321']
    elif kind=='wildcard':fil['values']=['*']
    elif kind=='extra_value':fil['values'].append('vpc-87654321')
    elif kind=='no_filter':q['filters']=[]
    elif kind=='extra_filter':q['filters'].append(copy.deepcopy(fil))
    elif kind=='wrong_filter':fil['name']='attachment.vpc-id'
    elif kind=='account':q['account']='111111111111'
    elif kind=='region':q['region']='us-east-1'
    elif kind=='operation':q['operation']='describe-vpcs'
    elif kind=='mode':q['mode']='LIVE'
    elif kind=='endpoint':q['endpoint']='synthetic'
    elif kind=='extra_param':q['max_results']=10
    elif kind=='first_token':q['continuation']='x'
    elif kind in ('missing_token','wrong_token','repeated_token'):
        pages[:]=[page(f,op,next_token='x',outcome='MORE'),page(f,op,token=None if kind=='missing_token' else 'y' if kind=='wrong_token' else 'x',next_token='x' if kind=='repeated_token' else None,outcome='MORE' if kind=='repeated_token' else 'DONE')]
    elif kind=='surplus':pages.append(page(f,op))
    elif kind=='outcome_token':p['raw']=b'{"Subnets":[],"NextToken":"x"}'
    elif kind=='response_vpc':p['raw']=b'{"Subnets":[{"VpcId":"vpc-87654321"}]}'
    elif kind=='response_missing':p['raw']=b'{"Subnets":[{}]}'
    elif kind=='error_body':p['outcome']='ERROR'
    elif kind=='unapproved_op':f['fixtures']['describe-vpcs']=[]
    else:f['confirmed_digest']='0'*64
    with pytest.raises(plan.PlanError):req.review(**f)


@pytest.mark.parametrize('kind',['empty','more','cancel','denied','expired','budget','unreached'])
def test_incomplete(kind):
    f=fixture(['describe-subnets','describe-vpcs']);op='describe-subnets';pages=f['fixtures'][op]
    if kind=='empty':pages.clear()
    elif kind=='more':pages[:]=[page(f,op,next_token='x',outcome='MORE')]
    elif kind=='cancel':pages[0]['cancelled']=True
    elif kind=='denied':pages[:]=[page(f,op,outcome='DENIED')]
    elif kind=='expired':pages[0]['elapsed_ms']=100000
    elif kind=='budget':
        p=f['plan'];p['max_attempts']=2;f['receipt']=plan.record_mock_approval(p,plan.plan_digest(p),1000);f['confirmed_digest']=auth.contract_digest(p,f['role'],f['policy']);pages[:]=[page(f,op,next_token='x',outcome='MORE'),page(f,op,token='x')]
    else:f['fixtures']['describe-vpcs']=[]
    assert req.review(**f)['status']=='SYNTHETIC_REQUEST_CHAIN_INCOMPLETE'
