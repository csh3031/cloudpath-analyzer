"""Review the exact fixed synthetic worker context before consuming approval.

No arbitrary plans, real credentials, network, time source or AWS adapter.
This is a local consistency gate, not a live execution authorization.
"""
from scripts import collector_authorization_contract as auth
from scripts import collector_transport_contract as transport
from scripts import collector_session_contract as session
from scripts.collector_mock_supervisor import context, fixed_audit
from scripts.collector_mock_pipeline import simulate_projected
from scripts.collector_mock_ledger import _digest
from scripts.collector_plan import _require


def _fixture():
    p, r, i = context()
    role = 'synthetic-fixed-worker'
    policy = {'Version':'2012-10-17','Statement':[{'Effect':'Allow',
              'Action':['ec2:DescribeVpcs'],'Resource':'*',
              'Condition':{'StringEquals':{'aws:RequestedRegion':p['region']}}}]}
    caller = {'mode':'MOCK_ONLY','account':p['account'],
              'arn':'arn:aws:sts::000000000000:assumed-role/synthetic-fixed-worker/session'}
    lease = dict(mode='MOCK_ONLY',lease_id='synthetic-fixed',issued_at=1000,
                 expires_at=1100,source='SYNTHETIC_METADATA_ONLY',refresh=False,persist=False)
    op = 'describe-vpcs'
    page = dict(request=dict(mode='MOCK_ONLY',operation=op,region=p['region'],account=p['account'],
                filters=[{'name':'vpc-id','values':[p['vpc_id']]}]),outcome='DONE',elapsed_ms=1,
                cancelled=False,raw=b'{"Vpcs":[{"VpcId":"vpc-00000000"}]}')
    return dict(plan=p,receipt=r,identity=i,start=1001,role=role,policy=policy,
                confirmed_digest=auth.contract_digest(p,role,policy),caller=caller,
                fixtures={op:[page]},transport_confirmed_digest=transport.contract_digest(p,role,policy),
                intents={op:[transport.expected_transport(p)]},lease=lease,
                session_confirmed_digest=session.contract_digest(p,r,role,policy,caller,lease),
                uses={op:[dict(mode='MOCK_ONLY',lease_id=lease['lease_id'],start_ms=1001000,end_ms=1001001)]})


def review_fixed():
    f = _fixture()
    p,r,i = context()
    _require(f['plan']==p and f['receipt']==r and f['identity']==i and
             type(f['start']) is int and f['start']==1001,'MOCK_FIXED_CONTEXT_MISMATCH')
    result = session.review(**f)
    _require(type(result) is dict and result.get('status')=='SYNTHETIC_SESSION_CHAIN_CONSISTENT'
             and all(type(result.get(k)) is int and result[k]==1 for k in
                     ('reviewed_uses','reviewed_attempts','completed_operations'))
             and result.get('actual_dispatch') is False and result.get('live_admission')=='DENIED'
             and result.get('product_gate')=='OPEN','MOCK_FIXED_CONTRACT_INCOMPLETE')
    prepared = {op:[{k:page[k] for k in ('outcome','elapsed_ms','cancelled','raw')}
                      for page in pages] for op,pages in f['fixtures'].items()}
    audit = simulate_projected(p,r,i,1001,prepared)['mock_audit']
    _require(audit==fixed_audit(),'MOCK_FIXED_CONTRACT_AUDIT_MISMATCH')
    return _digest(audit)
