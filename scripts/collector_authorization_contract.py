"""Offline synthetic authorization contract; never authenticates or dispatches.

Only a narrow canonical IAM policy shape is reviewed. This is not an IAM
simulator, effective permission proof, session policy deployment or AWS client.
"""
import hashlib
import json
from scripts.collector_plan import (validate_plan, plan_digest, check_mock_candidate,
                                    _shape, _require, _match)


def _actions(plan):
    return sorted('ec2:'+''.join(p.title() for p in op.split('-')) for op in plan['operations'])


def _role_name(role):
    _require(_match(role, r'[A-Za-z0-9_+=,.@-]{1,64}'), 'MOCK_ROLE_INVALID')
    return role


def _policy(p, policy):
    # Exact canonical shape, not a general policy evaluator. List order is immaterial.
    _shape(policy, frozenset(('Version','Statement')), 'MOCK_POLICY_SHAPE')
    _require(policy['Version']=='2012-10-17' and type(policy['Statement']) is list
             and len(policy['Statement'])==1, 'MOCK_POLICY_SHAPE')
    s=policy['Statement'][0]
    _shape(s, frozenset(('Effect','Action','Resource','Condition')), 'MOCK_POLICY_SHAPE')
    a=s['Action']
    _require(type(a) is list and len(a)==len(p['operations']) and
             all(type(x) is str for x in a) and sorted(a)==_actions(p), 'MOCK_POLICY_ACTION_SCOPE')
    _require(s['Effect']=='Allow' and s['Resource']=='*' and
             s['Condition']=={'StringEquals':{'aws:RequestedRegion':p['region']}}, 'MOCK_POLICY_REGION_OR_RESOURCE')
    return {'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':_actions(p),
            'Resource':'*','Condition':{'StringEquals':{'aws:RequestedRegion':p['region']}}}]}


def contract_digest(plan, role, policy):
    """Bind exact synthetic plan, expected role name, and canonical policy shape."""
    p=validate_plan(plan)
    material={'schema':'cloudpath-mock-authz-contract-v1','plan_sha256':plan_digest(p),
              'role':_role_name(role),'policy':_policy(p,policy)}
    return hashlib.sha256(json.dumps(material,sort_keys=True,separators=(',',':'),
                      ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest()


def review(plan, receipt, identity, now, role, policy, confirmed_digest, caller,
           *, cancelled, attempts_used, operation):
    """Pure local consistency review; never reads credentials or sends requests.

    caller is a synthetic claim, not an STS response. Caller identity alone would
    not prove least privilege. VPC is a request/response boundary, not IAM scope.
    """
    p=validate_plan(plan)
    check_mock_candidate(p,receipt,identity,now,cancelled=cancelled,
                         attempts_used=attempts_used,operation=operation)
    expected=contract_digest(p,role,policy)
    _require(type(confirmed_digest) is str and confirmed_digest==expected,'MOCK_AUTHZ_NOT_CONFIRMED')
    _shape(caller,frozenset(('mode','account','arn')),'MOCK_CALLER_SHAPE')
    _require(caller['mode']=='MOCK_ONLY' and type(caller['account']) is str
             and caller['account']==p['account'],'MOCK_CALLER_ACCOUNT')
    prefix='arn:aws:sts::'+p['account']+':assumed-role/'+role+'/'
    arn=caller['arn']
    _require(type(arn) is str and len(arn)<=256 and arn.startswith(prefix)
             and _match(arn[len(prefix):],r'[A-Za-z0-9_+=,.@-]{2,64}'),'MOCK_CALLER_ROLE')
    return dict(schema='cloudpath-mock-authz-review-v1',status='SYNTHETIC_CONSISTENT_ONLY',
                policy_shape='EXACT_REGION_ACTION_SCOPE',caller_identity='UNAUTHENTICATED_SYNTHETIC',
                effective_permissions='NOT_VERIFIED',vpc_iam_enforcement='NOT_ESTABLISHED',
                request_scope_enforcement='NOT_VERIFIED',actual_dispatch=False,
                live_admission='DENIED',product_gate='OPEN')
