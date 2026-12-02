"""Cross-module selected forwarding and original direct grant declaration coverage."""
import copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_sibling_policy import project,P,T,C,att,role,consumer,policy,DENY,ALLOW
from test_iac_iam_module_policy import entry,REQ
from test_iac_iam_forwarding_resources import repeated

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def run(d,p=P,t=T,c=C,**kw):
    old=copy.deepcopy(d)
    args=(entry(d),p,t,c,REQ)
    r=compose_multilevel_iam_policy_zip(*args,root='.',check_selection_coverage=True,**kw)
    coverage=r.pop('selection_coverage')
    assert r==compose_multilevel_iam_policy_zip(*args,root='.',**kw) and old==d
    assert r['authorization_status']=='UNKNOWN' and not r['complete'] and not coverage['effective_policy_set_complete']
    assert coverage['selected_count']==1
    assert not any(x in repr(coverage) for x in ('Statement','example-bucket','123456789012',p,t,c))
    return coverage

def add(d,kind='aws_iam_role_policy',**attrs):
    d['consumer/main.tf']['resource'].append({kind:{'extra':attrs}})

def test_selected_only():
    c=run(project());assert c['status']=='UNKNOWN' and c['candidate_count']==1 and c['omitted_count']==0
    assert 'OTHER_MODULE_SCOPES_UNVERIFIED' in c['reason_codes']

@pytest.mark.parametrize('field',['name','id'])
def test_inline_omission(field):
    d=project();add(d,role='${aws_iam_role.p.'+field+'}',policy=policy(DENY))
    c=run(d);assert c['status']=='OMITTED_DIRECT_CANDIDATES' and c['candidate_count']==2 and c['omitted_count']==1

def test_attachment_omission():
    d=project();add(d,'aws_iam_role_policy_attachment',role='${aws_iam_role.p.name}',policy_arn='${var.other}')
    c=run(d);assert c['omitted_count']==1 and 'ADDITIONAL_ATTACHMENT_POLICY_NOT_VERIFIED' in c['reason_codes']

@pytest.mark.parametrize('target',['${aws_iam_role.other.name}','literal','${var.other}'])
def test_unresolved_target(target):
    d=project();add(d,role=target);c=run(d)
    assert c['status']=='UNKNOWN' and c['omitted_count']==0 and 'DIRECT_TARGET_UNCORROBORATED' in c['reason_codes']

def test_provider_unresolved():
    d=project();add(d,role='${aws_iam_role.p.name}',provider='${aws.other}')
    c=run(d);assert c['omitted_count']==0 and 'DIRECT_DECLARATION_SCOPE_UNRESOLVED' in c['reason_codes']

def test_embedded():
    d=project();role(d)['managed_policy_arns']=['arn:example'];c=run(d)
    assert 'EMBEDDED_POLICY_UNMODELED' in c['reason_codes']

def test_unsupported():
    d=project();add(d,'aws_iam_policy_attachment',roles=['${aws_iam_role.p.name}']);c=run(d)
    assert 'OTHER_IAM_DECLARATION_UNMODELED' in c['reason_codes']

def test_failed_forwarding():
    d=project();consumer(d)['policy_arn']='${module.missing.arn}';c=run(d)
    assert c['status']=='UNKNOWN' and c['candidate_count'] is None and c['reason_codes']==['SELECTED_LINK_UNRESOLVED']

@pytest.mark.parametrize('n',[129,-1,True,'${var.n}'])
def test_unresolved_count(n):
    d=project();add(d,role='${aws_iam_role.p.name}',count=n);c=run(d)
    assert c['candidate_count'] is None and 'INSTANCE_EXPANSION_UNRESOLVED' in c['reason_codes']

def test_zero():
    d=project();add(d,role='${aws_iam_role.p.name}',count=0);assert run(d)['omitted_count']==0

def test_repeated_exact():
    d=repeated();c=run(d,P+'[1]',T+'[1]',C+'[1]',explicit_repeated_iam=True)
    assert c['candidate_count']==2 and c['omitted_count']==1

def test_repeated_iteration():
    d=repeated();att(d)['role']='${aws_iam_role.p[count.index].name}'
    c=run(d,P+'[1]',T+'[1]',C+'[1]',explicit_repeated_iam=True,explicit_iteration_forwarding=True)
    assert c['candidate_count']==1 and c['omitted_count']==0

def test_keyed_additional():
    d=project();add(d,role='${aws_iam_role.p.name}',for_each={'a':'a','b':'b'})
    assert run(d)['omitted_count']==2

def test_limit():
    d=project()
    for i in range(3):d['consumer/main.tf']['resource'].append({'aws_iam_role_policy':{f'extra{i}':{'count':128,'role':'${aws_iam_role.p.name}'}}})
    c=run(d);assert c['candidate_count'] is None and 'INSTANCE_COVERAGE_LIMIT' in c['reason_codes']

def test_invalid_flag():
    with pytest.raises(ValueError,match='selection coverage mode'):
        compose_multilevel_iam_policy_zip(entry(project()),P,T,C,REQ,root='.',check_selection_coverage=1)

def test_real_parser():
    d={'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
''','producer/main.tf':'''resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected.arn }
''','consumer/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
resource "aws_iam_role_policy" "extra" {
 role = aws_iam_role.p.name
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''}
    c=run(d);assert c['status']=='OMITTED_DIRECT_CANDIDATES' and c['omitted_count']==1
