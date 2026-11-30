import copy
import json
import pytest
from backend.iac.iam_hcl_policy import evaluate_hcl_iam_policy, evaluate_hcl_iam_policy_files, compose_hcl_iam_policies
from test_iac_iam_hcl_policy import A, EXPR, J, docs, run
from test_iac_iam_policy_evaluation import REQUEST, ALLOW, DENY

REQ = json.dumps(REQUEST).encode()
P='aws_iam_role.p'
I='aws_iam_role_policy.inline'
T='aws_iam_role_policy_attachment.link'
B='aws_iam_policy.boundary'

def policy(s):
    return json.dumps({'Version':'2012-10-17','Statement':s})


def input_docs(expr=EXPR.replace('"Allow"','var.effect'), spec=None, locals_=None):
    d=docs(expr)
    d.append({'variable':[{'effect':{'default':'"Allow"','type':'${string}'} if spec is None else spec}]})
    if locals_ is not None:
        d.append({'locals':[locals_]})
    return d

@pytest.mark.parametrize('expr,local,expected', [
    (EXPR.replace('"Allow"','var.effect'),None,'ALLOW_CANDIDATE'),
    (EXPR.replace('"Allow"','local.effect'),{'effect':'${var.effect}'},'ALLOW_CANDIDATE'),
    (EXPR.replace('"Allow"','local.effect'),{'effect':'"Deny"'},'EXPLICIT_DENY'),
    (EXPR.replace('"Allow"','local.effect'),{'effect':'${local.other}','other':'${var.effect}'},'ALLOW_CANDIDATE'),
    (EXPR.replace('"Allow"','local.values.effect'),{'values':{'effect':'"Allow"'}},'ALLOW_CANDIDATE'),
    (EXPR.replace('"s3:GetObject"','local.actions'),{'actions':['"s3:GetObject"','"s3:ListBucket"']},'ALLOW_CANDIDATE'),
    ('${jsonencode(local.policy)}',{'policy':{'Version':'2012-10-17','Statement':ALLOW}},'ALLOW_CANDIDATE'),
])
def test_input_candidates(expr,local,expected):
    d=input_docs(expr,locals_=local)
    x=run(d,resolve_inputs=True)
    assert x['document_status']=='NORMALIZED_DEFAULT_LOCAL_CANDIDATE'
    assert x['input_resolution_status']=='DEFAULT_LOCAL_CANDIDATE'
    assert x['document_match_status']==expected

@pytest.mark.parametrize('spec',[{}, {'default':'"Allow"','sensitive':True}, {'default':'"Allow"','sensitive':'${false}'}, {'default':'"Allow"','ephemeral':True}, {'default':'"Allow"','validation':[]}, {'default':'"Allow"','type':'${number}'}, {'default':'${local.effect}'}, {'default':'"${var.other}"'}, {'default':'"Allow"','nullable':'${true}'}])
def test_unresolved_variable(spec):
    x=run(input_docs(spec=spec),resolve_inputs=True)
    assert x['document_match_status']=='UNKNOWN' and x['input_resolution_status']=='UNRESOLVED'

@pytest.mark.parametrize('locals_', [{'effect':'${local.effect}'},{'effect':'${local.other}','other':'${local.effect}'},{'effect':'${var.missing}'},{'effect':'${file("/etc/passwd")}'},{'effect':'${sensitive(var.effect)}'},{'effect':'${data.aws_iam_policy_document.x.json}'},{'effect':'${var.effect}','__is_block__':True}])
def test_local_limits(locals_):
    d=input_docs(EXPR.replace('"Allow"','local.effect'),locals_=locals_)
    if locals_.get('__is_block__'):
        assert run(d,resolve_inputs=True)['document_match_status']=='ALLOW_CANDIDATE'
    else:
        assert run(d,resolve_inputs=True)['document_match_status']=='UNKNOWN'

@pytest.mark.parametrize('expr',[EXPR.replace('"Allow"','var.effect[0]'), EXPR.replace('"Allow"','local.effect + "x"'), EXPR.replace('"Allow"','"${var.effect}"'), EXPR.replace('"Allow"','aws_iam_role.p.name'), '${var.effect}', '${jsonencode(data.foo.bar)}'])
def test_unsupported_expression(expr):
    assert run(input_docs(expr),resolve_inputs=True)['document_match_status']=='UNKNOWN'


def test_opt_in_and_literal():
    assert run(input_docs())['document_match_status']=='UNKNOWN'
    assert run(docs(J),resolve_inputs=True)['input_resolution_status']=='NOT_REQUIRED'
    with pytest.raises(ValueError):run(docs(J),resolve_inputs='true')

@pytest.mark.parametrize('key',['variable','locals'])
def test_duplicate_declarations(key):
    d=input_docs(locals_={'effect':'"Allow"'})
    d.append({key:copy.deepcopy(next(i[key] for i in d if key in i))})
    assert run(d,resolve_inputs=True)['document_match_status']=='UNKNOWN'


def test_expansion_limits():
    # Input collections stay bounded even if repeated across a policy object.
    d=input_docs('${jsonencode({Version="2012-10-17",Statement=local.rows})}',locals_={'rows':[ALLOW]*129})
    assert run(d,resolve_inputs=True)['document_match_status']=='UNKNOWN'


def composition(inline=ALLOW, managed=ALLOW, boundary=None, **principal):
    if boundary is not None:principal['permissions_boundary']='${'+B+'.arn}'
    d=[{'resource':[
        {'aws_iam_role':{'p':principal}},
        {'aws_iam_role_policy':{'inline':{'role':'${'+P+'.name}','policy':policy(inline)}}},
        {'aws_iam_policy':{'selected':{'policy':policy(managed)},'boundary':{'policy':policy(boundary or ALLOW)}}},
        {'aws_iam_role_policy_attachment':{'link':{'role':'${'+P+'.name}','policy_arn':'${'+A+'.arn}'}}},
    ]}]
    return d

SEL=[{'policy':I,'attachment':None},{'policy':A,'attachment':T}]

def compose(d, selections=SEL, principal=P, req=REQUEST):
    before=copy.deepcopy(d)
    r=compose_hcl_iam_policies(d,principal,selections,json.dumps(req).encode())
    assert d==before and r['authorization_status']=='UNKNOWN' and r['complete'] is False and not r['live_observation']
    assert all(s not in repr(r) for s in ('123456789012','example-bucket','PRIVATE_OBJECT','Statement','Effect',P,A,T))
    assert r['inventory_registration']=='NOT_PERFORMED'
    return r

NO={**ALLOW,'Action':'s3:PutObject'}
@pytest.mark.parametrize('inline,managed,boundary,expected',[
    (ALLOW,ALLOW,None,'SELECTED_GRANT_ALLOW_CANDIDATE'),(ALLOW,NO,None,'SELECTED_GRANT_ALLOW_CANDIDATE'),(NO,NO,None,'SELECTED_GRANT_NO_ALLOW_CANDIDATE'),
    (ALLOW,DENY,None,'EXPLICIT_DENY_CANDIDATE'),(DENY,ALLOW,ALLOW,'EXPLICIT_DENY_CANDIDATE'),
    (ALLOW,ALLOW,DENY,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,ALLOW,NO,'SELECTED_GRANT_NO_ALLOW_CANDIDATE'),
    (ALLOW,ALLOW,ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(NO,NO,ALLOW,'SELECTED_GRANT_NO_ALLOW_CANDIDATE'),
])
def test_composition(inline,managed,boundary,expected):
    r=compose(composition(inline,managed,boundary))
    assert r['selected_grant_status']==expected
    assert r['principal_status']=='DECLARATION_KIND_CANDIDATE_NOT_IDENTITY_MATCH'
    if boundary is None:assert r['boundary_status']=='NOT_DECLARED_IN_SUBMITTED_HCL'

@pytest.mark.parametrize('change',['attachment','inline','boundary','principal_provider','attachment_provider','policy_provider','cross_account','principal_kind','unknown_document'])
def test_composition_unresolved(change):
    d=composition();r=d[0]['resource'];req=REQUEST
    if change=='attachment':r[3]['aws_iam_role_policy_attachment']['link']['policy_arn']='${'+B+'.arn}'
    elif change=='inline':r[1]['aws_iam_role_policy']['inline']['role']='some-name'
    elif change=='boundary':r[0]['aws_iam_role']['p']['permissions_boundary']='${var.boundary}'
    elif change=='principal_provider':r[0]['aws_iam_role']['p']['provider']='${aws.other}'
    elif change=='attachment_provider':r[3]['aws_iam_role_policy_attachment']['link']['provider']='${aws.other}'
    elif change=='policy_provider':r[2]['aws_iam_policy']['selected']['provider']='${aws.other}'
    elif change=='cross_account':req={**REQUEST,'bucket_account':'999999999999'}
    elif change=='principal_kind':req={**REQUEST,'principal_arn':REQUEST['principal_arn'].replace(':role/',':user/')}
    elif change=='unknown_document':r[2]['aws_iam_policy']['selected']['policy']='${var.policy}'
    assert compose(d,req=req)['selected_grant_status']=='UNKNOWN'


def test_composition_default_local():
    d=composition();d[0]['resource'][2]['aws_iam_policy']['selected']['policy']=EXPR.replace('"Allow"','local.effect')
    d.append({'locals':[{'effect':'"Deny"'}]})
    r=compose(d);assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert r['identity_documents'][1]['document_status']=='NORMALIZED_DEFAULT_LOCAL_CANDIDATE'

@pytest.mark.parametrize('sel',[[], SEL*2,[{'policy':A,'attachment':T},{'policy':B,'attachment':T}], [{'policy':A}], [{'policy':'module.x.'+A,'attachment':T}], [{'policy':A,'attachment':None,'extra':True}]])
def test_invalid_selection(sel):
    with pytest.raises(ValueError):compose(composition(),selections=sel)

@pytest.mark.parametrize('source',[
    'variable "effect" {\n type = string\n default = "Allow"\n}\n',
    'locals {\n effect = "Allow"\n}\n',
])
def test_real_hcl_input(source):
    expr=EXPR.replace('"Allow"', 'var.effect' if source.startswith('variable') else 'local.effect')[2:-1]
    raw=(source+'\nresource "aws_iam_policy" "selected" {\n policy = '+expr+'\n}').encode()
    x=evaluate_hcl_iam_policy_files([raw],A,REQ,resolve_inputs=True)
    assert x['document_status']=='NORMALIZED_DEFAULT_LOCAL_CANDIDATE' and x['document_match_status']=='ALLOW_CANDIDATE'


def test_composition_files_limit():
    from backend.iac.iam_hcl_policy import compose_hcl_iam_policy_files
    with pytest.raises(ValueError):compose_hcl_iam_policy_files([b'x'*1048577],P,SEL,REQ)


def test_real_hcl_composition():
    from backend.iac.iam_hcl_policy import compose_hcl_iam_policy_files
    source=('resource "aws_iam_role" "p" {}\n'
            'resource "aws_iam_role_policy" "inline" {\n role = aws_iam_role.p.name\n policy = '+json.dumps(J)+'\n}\n'
            'resource "aws_iam_policy" "selected" {\n policy = '+json.dumps(J)+'\n}\n'
            'resource "aws_iam_role_policy_attachment" "link" {\n role = aws_iam_role.p.name\n policy_arn = aws_iam_policy.selected.arn\n}\n').encode()
    r=compose_hcl_iam_policy_files([source],P,SEL,REQ)
    assert r['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'
    assert r['authorization_status']=='UNKNOWN' and r['input_identity'].startswith('sha256-hcl-iam-root-v1:')


def test_deny_with_unknown_selection():
    d=composition(inline=DENY)
    d[0]['resource'][2]['aws_iam_policy']['selected']['policy']='${var.unknown}'
    assert compose(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
