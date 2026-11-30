"""Opt-in selected repeated IAM resources: no real AWS authorization."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from test_iac_iam_module_policy import fixture, entry, P, SEL, REQ, ALLOW, DENY

I=SEL[0]['policy']; A=SEL[1]['policy']; T=SEL[1]['attachment']; B='aws_iam_policy.boundary'

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))


def attrs(d,address):
    kind,label=address.split('.')
    return next(b[kind][label] for b in d['iam/main.tf']['resource'] if kind in b and label in b[kind])


def project(*,each=False,boundary=None,inline=ALLOW,managed=ALLOW):
    d=fixture(inline=inline,managed=managed,boundary=boundary)
    suffix='each.key' if each else 'count.index'
    for a in (P,I,A,T,B):
        attrs(d,a).update({'for_each':{'blue':1,'green':2}} if each else {'count':2})
    for a,f,target,attr in ((I,'role',P,'name'),(T,'role',P,'name'),(T,'policy_arn',A,'arn')):
        attrs(d,a)[f]='${'+target+'['+suffix+'].'+attr+'}'
    if boundary is not None:attrs(d,P)['permissions_boundary']='${'+B+'['+suffix+'].arn}'
    return d


def run(d,suffix='[0]',*,principal=None,selected=None,prefix='module.iam.',repeat=True,iam=True):
    before=copy.deepcopy(d)
    principal=principal or prefix+P+suffix
    if selected is None:
        selected=[{'policy':prefix+s['policy']+suffix,'attachment':prefix+s['attachment']+suffix if s['attachment'] else None} for s in SEL]
    r=compose_local_module_iam_policy_zip(entry(d),principal,selected,REQ,root='.',explicit_module_inputs=True,explicit_child_aliases=True,explicit_repeated_modules=repeat,explicit_repeated_iam=iam)
    assert d==before and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert all(x not in repr(r) for x in ('Statement','example-bucket','123456789012','cp_selected_',principal))
    return r

@pytest.mark.parametrize('suffix',['[0]','[1]'])
def test_count(suffix):
    r=run(project(),suffix);assert r['module_status']=='SELECTED_LOCAL_IAM_INSTANCE_CANDIDATE' and r['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'

@pytest.mark.parametrize('suffix',['["blue"]','["green"]'])
def test_each(suffix):
    r=run(project(each=True),suffix);assert r['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'

@pytest.mark.parametrize('suffix',['','[2]','["0"]'])
def test_bad_index(suffix):
    r=run(project(),suffix);assert r['module_status']=='IAM_RESOURCE_INSTANCE_UNRESOLVED' and r['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('n',[False,0,-1,129,'${var.missing}','${file("/etc/passwd")}'])
def test_unresolved_count(n):
    d=project();attrs(d,I)['count']=n;assert run(d)['module_status']=='IAM_RESOURCE_INSTANCE_UNRESOLVED'

@pytest.mark.parametrize('field,value',[('role','${aws_iam_role.p[1].name}'),('role','${aws_iam_role.p.name}'),('role','${module.other.role.name}'),('role','${aws_iam_role.cp_selected_0.name}'),('role','"${aws_iam_role.p[0].name}"'),('role','${aws_iam_role.p[each.key].name}')])
def test_wrong_link(field,value):
    d=project(inline=DENY);attrs(d,I)[field]=value
    r=run(d);assert r['selected_grant_status']=='UNKNOWN' and r['identity_documents'][0]['link_status']=='UNKNOWN'

@pytest.mark.parametrize('boundary,expected',[(DENY,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE')])
def test_boundary(boundary,expected):
    assert run(project(boundary=boundary))['selected_grant_status']==expected


def test_boundary_unresolved():
    d=project(boundary=DENY);attrs(d,P)['permissions_boundary']='${aws_iam_policy.boundary[2].arn}'
    r=run(d);assert r['boundary_status']=='UNKNOWN' and r['selected_grant_status']=='UNKNOWN'


def test_managed_deny():
    assert run(project(managed=DENY))['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'


def test_wrong_managed_index():
    d=project(managed=DENY);attrs(d,T)['policy_arn']='${aws_iam_policy.selected[1].arn}'
    r=run(d);assert r['selected_grant_status']=='UNKNOWN' and r['identity_documents'][1]['link_status']=='UNKNOWN'


def test_exact_literal_index():
    d=project();attrs(d,I)['role']='${aws_iam_role.p[0].name}';assert run(d)['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'


def test_literal_string_index():
    d=project(each=True);attrs(d,I)['role']='${aws_iam_role.p["blue"].name}';assert run(d,'["blue"]')['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'


def test_iteration_policy_unsupported():
    d=project();attrs(d,I)['policy']='${jsonencode({Version="2012-10-17",Statement=[{Effect=each.value,Action="s3:GetObject",Resource="*"}]})}'
    assert run(d)['selected_grant_status']=='UNKNOWN'


def test_conflicting_meta():
    d=project();attrs(d,I)['for_each']={'blue':1};assert run(d)['module_status']=='IAM_RESOURCE_INSTANCE_UNRESOLVED'


def test_module_instance_and_resource_instance():
    d=project();d['main.tf']['module'][0]['iam']['count']=2
    a=run(d,prefix='module.iam[0].');b=run(d,prefix='module.iam[1].')
    assert a['selected_grant_status']==b['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'
    assert a['selection_identity']!=b['selection_identity']


def test_modes():
    with pytest.raises(ValueError,match='Invalid repeated IAM mode'):run(project(),repeat=False)
    with pytest.raises(ValueError,match='Invalid fixed Module IAM address'):run(project(),iam=False)
    d=fixture();assert run(d,'')['input_identity']!=run(d,'',iam=False)['input_identity']


def test_cross_module():
    with pytest.raises(ValueError,match='Cross-Module'):
        run(project(),selected=[{'policy':'module.other.'+I+'[0]','attachment':None}])


def test_sensitive_count():
    d=project();d['iam/main.tf']['variable']=[{'n':{'default':2,'sensitive':True}}];attrs(d,I)['count']='${var.n}'
    assert run(d)['module_status']=='MODULE_INPUT_UNRESOLVED' or run(d)['module_status']=='IAM_RESOURCE_INSTANCE_UNRESOLVED'


def test_real_parser():
    d={'main.tf':'module "iam" { source = "./iam" }', 'iam/main.tf':'''resource "aws_iam_role" "p" { count = 2 }
resource "aws_iam_role_policy" "inline" {
 count = 2
 role = aws_iam_role.p[count.index].name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''}
    for i in range(2):
        r=run(d,f'[{i}]',selected=[{'policy':f'module.iam.{I}[{i}]','attachment':None}]);assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE',r
