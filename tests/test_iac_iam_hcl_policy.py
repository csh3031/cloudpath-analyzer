import copy
import json
import pytest
from backend.iac.iam_hcl_policy import evaluate_hcl_iam_policy, evaluate_hcl_iam_policy_files
from test_iac_iam_policy_evaluation import REQUEST, ALLOW, DENY, fixture, evaluate

A='aws_iam_policy.selected'
DOC={'Version':'2012-10-17','Statement':ALLOW}
J=json.dumps(DOC)
EXPR='${jsonencode({Version = "2012-10-17", Statement = [{Effect="Allow", Action="s3:GetObject", Resource="arn:aws:s3:::example-bucket/*"}]})}'

def docs(value=J,kind='aws_iam_policy',**attrs):
    return [{'resource':[{kind:{'selected':{'policy':value,**attrs}}}]}]

def run(d, address=A, request=REQUEST, **kwargs):
    before=copy.deepcopy(d)
    x=evaluate_hcl_iam_policy(d,address,json.dumps(request).encode(),**kwargs)
    assert d==before and x['authorization_status']=='UNKNOWN' and not x['complete'] and not x['live_observation']
    assert x['inventory_registration']=='NOT_PERFORMED' and x['sensitivity_status']=='HCL_UNVERIFIED'
    assert all(s not in repr(x) for s in ('PRIVATE_OBJECT','123456789012','example-bucket','Statement','Effect'))
    return x

@pytest.mark.parametrize('value',[J,json.dumps(J),EXPR,EXPR.replace(', Statement','\nStatement'),EXPR.replace('Version =','"Version":'),EXPR.replace('}]','},]'),EXPR.replace('Statement = [','Statement = [\n')])
def test_literals(value):
    x=run(docs(value)); assert x['document_status']=='NORMALIZED_LITERAL_CANDIDATE' and x['document_match_status']=='ALLOW_CANDIDATE'

@pytest.mark.parametrize('statement,expected',[(DENY,'EXPLICIT_DENY'),([ALLOW,DENY],'EXPLICIT_DENY'),({**ALLOW,'Action':'s3:PutObject'},'NO_MATCHING_ALLOW'),({**ALLOW,'Condition':{'Bool':{'aws:SecureTransport':'false'}}},'NO_MATCHING_ALLOW'),([ALLOW,{**DENY,'NotAction':'s3:PutObject'}],'UNKNOWN')])
def test_plan_parity(statement,expected):
    x=run(docs(json.dumps({'Version':'2012-10-17','Statement':statement})))
    p=evaluate(fixture(statement))
    assert x['document_match_status']==p['document_match_status']==expected

@pytest.mark.parametrize('value',[None,{},'${var.policy}','${local.policy}','${file("/etc/passwd")}', '${data.aws_iam_policy_document.x.json}', '${jsonencode(var.policy)}',EXPR.replace('"Allow"','var.effect'),EXPR.replace('"Allow"','sensitive("Allow")'),EXPR.replace('"Allow"','"${var.effect}"'),EXPR.replace('"Allow"','"%{ if true }Allow"'),EXPR.replace('Version =','Version="2012-10-17",Version ='),EXPR.replace('Effect="Allow"','Effect="Allow" Effect="Deny"'),EXPR+'x','${jsonencode({for x in var.p : x => x})}',J.replace('Allow','${aws:username}'),J.replace('Allow','\\u0024{aws:username}'),J.replace('2012-10-17','2008-10-17'),'x'*65537, '{"Version":"2012-10-17","Version":"2012-10-17","Statement":{}}'])
def test_unresolved(value):
    x=run(docs(value));assert x['document_status']=='UNRESOLVED_OR_UNSUPPORTED_HCL_POLICY' and x['document_match_status']=='UNKNOWN'

@pytest.mark.parametrize('attr',['provider','count','for_each','dynamic'])
def test_restricted(attr):
    assert run(docs(**{attr:'anything'}))['document_status']=='UNSUPPORTED_DECLARATION_SCOPE'

@pytest.mark.parametrize('kind',['role','user','group'])
def test_inline_link(kind):
    p='aws_iam_'+kind+'.p'; k='aws_iam_'+kind+'_policy';d=docs(kind=k,**{kind:'${'+p+'.name}'})
    d[0]['resource'].append({'aws_iam_'+kind:{'p':{}}})
    x=run(d,k+'.selected',principal_address=p);assert x['link_status']=='EXACT_HCL_DECLARATION_CANDIDATE'

@pytest.mark.parametrize('kind',['role','user','group'])
def test_managed_link(kind):
    p='aws_iam_'+kind+'.p'; k='aws_iam_'+kind+'_policy_attachment';d=docs();d.append({'resource':[{'aws_iam_'+kind:{'p':{}}},{k:{'a':{kind:'${'+p+'.name}','policy_arn':'${'+A+'.arn}'}}}]})
    assert run(d,principal_address=p,attachment_address=k+'.a')['link_status']=='EXACT_HCL_DECLARATION_CANDIDATE'
    d[1]['resource'][1][k]['a']['policy_arn']='${'+A+'.name}'
    assert run(d,principal_address=p,attachment_address=k+'.a')['link_status']=='UNKNOWN'

def test_duplicate():
    with pytest.raises(ValueError,match='Invalid root HCL declarations'):run(docs()+docs())

def test_missing():
    assert run(docs(), 'aws_iam_policy.missing')['document_status']=='UNSUPPORTED_OR_ABSENT_POLICY_ADDRESS'

def test_cross_account():
    assert run(docs(),request={**REQUEST,'bucket_account':'999999999999'})['document_status']=='REQUEST_SCOPE_UNSUPPORTED'

def test_invalid_request():
    with pytest.raises(ValueError):run(docs(),request={**REQUEST,'action':'s3:PutObject'})

@pytest.mark.parametrize('address',['module.child.aws_iam_policy.selected',A+'[0]','bad'])
def test_unsupported_address(address):
    with pytest.raises(ValueError):run(docs(),address)

def test_raw_source_limits():
    with pytest.raises(ValueError):evaluate_hcl_iam_policy_files([b'x'*1048577],A,b'{}')

@pytest.mark.parametrize('expression',[json.dumps(J),EXPR[2:-1]])
def test_real_hcl_parser(expression):
    source=('resource "aws_iam_policy" "selected" {\n policy = '+expression+'\n}').encode()
    x=evaluate_hcl_iam_policy_files([source],A,json.dumps(REQUEST).encode())
    assert x['document_status']=='NORMALIZED_LITERAL_CANDIDATE' and x['document_match_status']=='ALLOW_CANDIDATE'
    assert x['input_identity'].startswith('sha256-hcl-iam-root-v1:')
