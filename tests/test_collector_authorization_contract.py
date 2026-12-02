import copy
import pytest
from scripts import collector_authorization_contract as auth
from scripts import collector_plan as plan


def fixture(ops=None):
    p=dict(schema=plan.SCHEMA,mode='MOCK_ONLY',partition='aws',account='000000000000',
           region='ap-northeast-2',vpc_id='vpc-12345678',operations=ops or list(plan.OPERATIONS),
           max_attempts=90,expires_at=1100)
    r=plan.record_mock_approval(p,plan.plan_digest(p),1000)
    i={k:p[k] for k in ('mode','partition','account','region')}
    pol={'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':auth._actions(p),
         'Resource':'*','Condition':{'StringEquals':{'aws:RequestedRegion':p['region']}}}]}
    role='synthetic-role'; caller={'mode':'MOCK_ONLY','account':p['account'],
        'arn':'arn:aws:sts::000000000000:assumed-role/synthetic-role/session'}
    return dict(plan=p,receipt=r,identity=i,now=1001,role=role,policy=pol,
                confirmed_digest=auth.contract_digest(p,role,pol),caller=caller,
                cancelled=False,attempts_used=0,operation=p['operations'][0])


def test_exact_contract():
    out=auth.review(**fixture());assert out['status']=='SYNTHETIC_CONSISTENT_ONLY'
    assert out['actual_dispatch'] is False and out['live_admission']=='DENIED'
    assert out['effective_permissions']=='NOT_VERIFIED' and out['vpc_iam_enforcement']=='NOT_ESTABLISHED'
    assert '000000000000' not in str(out) and 'synthetic-role' not in str(out)


@pytest.mark.parametrize('op',list(plan.OPERATIONS))
def test_single_operation(op):
    assert auth.review(**fixture([op]))['policy_shape']=='EXACT_REGION_ACTION_SCOPE'


def test_order_invariant():
    f=fixture();f['policy']['Statement'][0]['Action'].reverse();assert auth.review(**f)['live_admission']=='DENIED'


def test_no_input_mutation():
    f=fixture();before=copy.deepcopy(f);auth.review(**f);assert f==before


@pytest.mark.parametrize('kind',['wildcard','write','extra_read','missing','duplicate','scalar','resource','region','condition_extra','effect','notaction','extra_statement','version','extra_field'])
def test_bad_policy(kind):
    f=fixture();p=f['policy'];s=p['Statement'][0];a=s['Action']
    if kind=='wildcard':a[0]='ec2:Describe*'
    elif kind=='write':a[0]='ec2:CreateVpc'
    elif kind=='extra_read':a.append('ec2:DescribeVolumes')
    elif kind=='missing':a.pop()
    elif kind=='duplicate':a[0]=a[1]
    elif kind=='scalar':s['Action']=a[0]
    elif kind=='resource':s['Resource']='arn:aws:ec2:ap-northeast-2:000000000000:vpc/vpc-12345678'
    elif kind=='region':s['Condition']['StringEquals']['aws:RequestedRegion']='us-east-1'
    elif kind=='condition_extra':s['Condition']['StringEquals']['ec2:Vpc']='vpc-12345678'
    elif kind=='effect':s['Effect']='Deny'
    elif kind=='notaction':s['NotAction']=s.pop('Action')
    elif kind=='extra_statement':p['Statement'].append(copy.deepcopy(s))
    elif kind=='version':p['Version']='2008-10-17'
    else:p['Id']='other'
    with pytest.raises(plan.PlanError):auth.review(**f)


@pytest.mark.parametrize('kind',['account','arn_account','role','iam_user','root','partition','empty_session','nested_session','mode','extra','bad_role','digest','changed_plan','expired','cancelled','budget','operation','identity'])
def test_bad_binding(kind):
    f=fixture();c=f['caller']
    if kind=='account':c['account']='111111111111'
    elif kind=='arn_account':c['arn']=c['arn'].replace('000000000000','111111111111')
    elif kind=='role':c['arn']=c['arn'].replace('synthetic-role','other')
    elif kind=='iam_user':c['arn']='arn:aws:iam::000000000000:user/synthetic'
    elif kind=='root':c['arn']='arn:aws:iam::000000000000:root'
    elif kind=='partition':c['arn']=c['arn'].replace('arn:aws:','arn:aws-cn:')
    elif kind=='empty_session':c['arn']=c['arn'].rsplit('/',1)[0]+'/'
    elif kind=='nested_session':c['arn']+='/other'
    elif kind=='mode':c['mode']='LIVE'
    elif kind=='extra':c['extra']='synthetic'
    elif kind=='bad_role':f['role']='path/role'
    elif kind=='digest':f['confirmed_digest']='0'*64
    elif kind=='changed_plan':f['plan']['vpc_id']='vpc-87654321'
    elif kind=='expired':f['now']=1100
    elif kind=='cancelled':f['cancelled']=True
    elif kind=='budget':f['attempts_used']=90
    elif kind=='operation':f['operation']='describe-volumes'
    elif kind=='identity':f['identity']['region']='us-east-1'
    with pytest.raises(plan.PlanError):auth.review(**f)


def test_policy_digest_binds_role():
    f=fixture();assert auth.contract_digest(f['plan'],'other-role',f['policy'])!=f['confirmed_digest']
