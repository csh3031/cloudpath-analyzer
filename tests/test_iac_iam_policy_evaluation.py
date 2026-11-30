import copy
import json
import pytest
from backend.iac.iam_policy_evaluation import evaluate_planned_iam_policy
from test_plan_adapter import row, raw

ADDRESS = 'aws_iam_policy.selected'
REQUEST = {'principal_arn':'arn:aws:iam::123456789012:role/example', 'bucket_account':'123456789012',
           'action':'s3:GetObject', 'resource':'arn:aws:s3:::example-bucket/PRIVATE_OBJECT',
           'endpoint_id':'vpce-12345678','endpoint_type':'Gateway','vpc_id':'vpc-12345678','secure_transport':True}
ALLOW = {'Effect':'Allow','Action':'s3:GetObject','Resource':'arn:aws:s3:::example-bucket/*'}
DENY = {**ALLOW,'Effect':'Deny'}


def fixture(statements=ALLOW, *, kind='aws_iam_policy', scope='', suffix=''):
    value = json.dumps({'Version':'2012-10-17','Statement':statements})
    r = row(kind,'selected',{'policy':value},scope); r['address'] += suffix
    root = {'resources':[r]} if not scope else {'child_modules':[{'address':scope[:-1], 'resources':[r]}]}
    return {'format_version':'1.2','complete':True,'planned_values':{'root_module':root},'resource_changes':[{'address':r['address'],'mode':'managed','change':{'actions':['create'],'after':{'policy':value},'after_unknown':{},'after_sensitive':{}}}]}


def evaluate(d, address=ADDRESS, request=REQUEST):
    result=evaluate_planned_iam_policy(raw(d),address,raw(request))
    assert result['authorization_status']=='UNKNOWN' and not result['complete'] and not result['live_observation']
    assert result['attachment_status']==result['permissions_boundary_status']=='NOT_EVALUATED'
    assert result['inventory_registration']=='NOT_PERFORMED' and result['layer']=='PLANNED'
    assert all(s not in repr(result) for s in ('PRIVATE_OBJECT','123456789012','example-bucket','Effect','Statement'))
    return result


@pytest.mark.parametrize('statements,expected,allow,deny',[(ALLOW,'ALLOW_CANDIDATE',1,0),([ALLOW],'ALLOW_CANDIDATE',1,0),(DENY,'EXPLICIT_DENY',0,1),([ALLOW,DENY],'EXPLICIT_DENY',1,1),({**ALLOW,'Action':'s3:PutObject'},'NO_MATCHING_ALLOW',0,0),({**ALLOW,'Condition':{'Bool':{'aws:SecureTransport':'false'}}},'NO_MATCHING_ALLOW',0,0),({**DENY,'Condition':{'Bool':{'aws:SecureTransport':'true'}}},'EXPLICIT_DENY',0,1),([ALLOW,{**DENY,'Condition':{'IpAddress':{'aws:SourceIp':'10.0.0.0/8'}}}],'UNKNOWN',1,0)])
def test_document_match(statements,expected,allow,deny):
    x=evaluate(fixture(statements));assert x['document_status']=='NORMALIZED' and x['document_match_status']==expected
    assert (x['matching_allow_count'],x['matching_deny_count'])==(allow,deny)


@pytest.mark.parametrize('kind',['aws_iam_policy','aws_iam_role_policy','aws_iam_user_policy','aws_iam_group_policy'])
def test_policy_types(kind):
    assert evaluate(fixture(kind=kind),kind+'.selected')['document_match_status']=='ALLOW_CANDIDATE'


@pytest.mark.parametrize('kind',['aws_iam_role','aws_iam_user','aws_iam_group','aws_iam_role_policy_attachment'])
def test_not_identity_policy(kind):
    assert evaluate(fixture(kind=kind),kind+'.selected')['document_status']=='UNSUPPORTED_OR_ABSENT_POLICY_ADDRESS'


@pytest.mark.parametrize('mask,expected',[('after_sensitive','SENSITIVE'),('after_unknown','UNKNOWN_AFTER_APPLY'),('sensitive_values','SENSITIVE'),('missing_sensitive','UNRESOLVED_REFERENCE_OR_VALUE'),('missing_unknown','UNRESOLVED_REFERENCE_OR_VALUE'),('missing_row_mask','UNRESOLVED_REFERENCE_OR_VALUE'),('nested_mask','SENSITIVE')])
def test_masks(mask,expected):
    d=fixture();r=d['planned_values']['root_module']['resources'][0];c=d['resource_changes'][0]['change']
    if mask=='sensitive_values':r[mask]={'policy':True}
    elif mask=='missing_row_mask':del r['sensitive_values']
    elif mask=='missing_sensitive':del c['after_sensitive']
    elif mask=='missing_unknown':del c['after_unknown']
    elif mask=='nested_mask':c['after_sensitive']={'policy':{'Statement':[True]}}
    else:c[mask]={'policy':True}
    assert evaluate(d)['document_status']==expected


@pytest.mark.parametrize('value',['not-json','{"Version":"2012-10-17","Version":"2012-10-17","Statement":{}}','{"Version":"2008-10-17","Statement":{}}','{"Version":"2012-10-17","Statement":[]}','{"Version":"2012-10-17","Statement":[],"SECRET":1}',{'Statement':ALLOW},'x'*65537])
def test_invalid_document(value):
    d=fixture();d['planned_values']['root_module']['resources'][0]['values']['policy']=value;d['resource_changes'][0]['change']['after']['policy']=value
    assert evaluate(d)['document_status']=='INVALID_OR_UNSUPPORTED_POLICY_DOCUMENT'


@pytest.mark.parametrize('modify', ['missing','different','missing_field'])
def test_after_consistency(modify):
    d=fixture();c=d['resource_changes'][0]['change']
    if modify=='missing':del c['after']
    elif modify=='different':c['after']['policy']='{}'
    else:c['after']={}
    assert evaluate(d)['document_status']=='CHANGE_VALUE_UNCONFIRMED'


@pytest.mark.parametrize('scope,suffix',[('','[0]'),('module.child[0].','[1]'),('module.child["blue"].','["x"]')])
def test_exact_address(scope,suffix):
    d=fixture(scope=scope,suffix=suffix);assert evaluate(d,scope+ADDRESS+suffix)['document_status']=='NORMALIZED'
    assert evaluate(d,scope+ADDRESS)['document_status']=='UNSUPPORTED_OR_ABSENT_POLICY_ADDRESS'


@pytest.mark.parametrize('key,value',[('complete',False),('deferred_changes',[{}]),('action_invocations',[{}])])
def test_incomplete_plan(key,value):
    d=fixture();d[key]=value;assert evaluate(d)['document_status']=='PLAN_INCOMPLETE'


def test_unsupported_statement_preserved():
    d=fixture([ALLOW,{'Effect':'Deny','NotAction':'s3:PutObject','Resource':'*'}]);x=evaluate(d);assert x['document_match_status']=='UNKNOWN' and x['unresolved_statement_count']==1


def test_cross_account():
    assert evaluate(fixture(),request={**REQUEST,'bucket_account':'999999999999'})['document_status']=='REQUEST_SCOPE_UNSUPPORTED'


def test_invalid_request_rejected_even_without_policy():
    with pytest.raises(ValueError):evaluate(fixture(),address='aws_iam_policy.missing',request={**REQUEST,'action':'s3:PutObject'})


def test_change_metadata_mismatch():
    d=fixture();d['resource_changes'][0]['provider_name']='not-aws';assert evaluate(d)['document_status']=='CHANGE_METADATA_MISMATCH'


def test_plan_duplicate_json_rejected():
    with pytest.raises(ValueError):evaluate_planned_iam_policy(b'{"complete":true,"complete":false}',ADDRESS,raw(REQUEST))


def test_unmatched_condition_does_not_hide_unsupported_deny():
    d=fixture([ALLOW,{**DENY,'Condition':{'StringEquals':{'aws:PrincipalTag/team':'secret'}}}]);assert evaluate(d)['document_match_status']=='UNKNOWN'


def test_no_policy_value_in_error():
    d=fixture();d['planned_values']['root_module']['resources'][0]['values']['policy']='PRIVATE_OBJECT';d['resource_changes'][0]['change']['after']['policy']='PRIVATE_OBJECT';assert evaluate(d)['document_status']=='INVALID_OR_UNSUPPORTED_POLICY_DOCUMENT'


@pytest.mark.parametrize('mask',[{}, [], {'Statement':False}, [False]])
def test_non_scalar_policy_mask(mask):
    d=fixture();d['resource_changes'][0]['change']['after_unknown']={'policy':mask}
    assert evaluate(d)['document_status']=='UNRESOLVED_REFERENCE_OR_VALUE'
