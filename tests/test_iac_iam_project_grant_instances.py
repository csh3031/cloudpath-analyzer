"""Bounded outside-consumer direct target instances; not effective grants."""
import copy
import pytest
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_project_grant_links import parser, exported, grant, external
from test_iac_iam_project_scoped_grants import alias_project
from test_iac_iam_forwarding_resources import repeated
from test_iac_iam_sibling_policy import P,T,C,consumer,role,att,output
from test_iac_iam_module_policy import entry,REQ

def run(d,p=P,t=T,c=C,*,instances=True,resources=False,modules=False,aliases=False,dynamic=False):
    old=copy.deepcopy(d)
    flags=dict(root='.',explicit_repeated_iam=resources,explicit_repeated_modules=modules,
        explicit_provider_aliases=aliases,explicit_iteration_forwarding=dynamic,
        check_selection_coverage=True,check_project_selection_coverage=True,
        check_project_grant_links=True,check_project_grant_scope=True)
    r=compose_multilevel_iam_policy_zip(entry(d),p,t,c,REQ,**flags,check_project_grant_instances=instances)
    g=r.pop('project_grant_links')
    previous=compose_multilevel_iam_policy_zip(entry(d),p,t,c,REQ,**flags)
    previous.pop('project_grant_links')
    assert r==previous and d==old and r['authorization_status']=='UNKNOWN' and not r['complete']
    assert g['status']=='UNKNOWN' and not g['effective_policy_set_complete']
    assert 'secret_marker' not in repr(g) and 'aws.slot' not in repr(g)
    return g

def repeated_target():
    d=repeated();d['consumer/main.tf']['output']=[{'principal':{'value':'${aws_iam_role.p[1].name}'}}];return d

def select(d,**kw):return run(d,P+'[1]',T+'[1]',C+'[1]',resources=True,**kw)

@pytest.mark.parametrize('count',[0,1,2,128])
def test_count(count):
    g=select(grant(repeated_target(),count=count))
    assert g['additional_target_link_candidate_count']==count and g['unresolved_target_declaration_count']==0
    assert g['unresolved_expansion_template_count']==0
    assert g['count_unit']=='DIRECT_GRANT_DECLARATION_INSTANCE'

@pytest.mark.parametrize('attrs',[{'count':True},{'count':129},{'count':'${var.n}'},{'for_each':'${var.m}'},{'count':1,'for_each':{}},{'for_each':{'"a"':1,'a':2}}])
def test_unknown_expansion(attrs):
    g=select(grant(repeated_target(),**attrs))
    assert g['additional_target_link_candidate_count']==0 and g['unresolved_target_declaration_count']==0
    assert g['unresolved_expansion_template_count']==1
    assert 'OUTSIDE_IAM_INSTANCE_EXPANSION_UNRESOLVED' in g['reason_codes']

@pytest.mark.parametrize('keys',[{}, {'blue':1,'green':2}, {'"blue"':'"v"'}])
def test_each(keys):
    g=select(grant(repeated_target(),for_each=keys))
    assert g['additional_target_link_candidate_count']==len(keys)

@pytest.mark.parametrize('ref',['${aws_iam_role.p[0].name}','${aws_iam_role.p.name}','${aws_iam_role.p[2].name}','${aws_iam_role.p[1].arn}'])
def test_wrong_leaf(ref):
    d=grant(repeated_target(),count=2);d['consumer/main.tf']['output'][0]['principal']['value']=ref
    g=select(d);assert g['additional_target_link_candidate_count']==0 and g['unresolved_target_declaration_count']==2

def test_wrong_provider():
    g=run(grant(alias_project(),count=2,provider='${aws}'),aliases=True)
    assert g['unresolved_target_declaration_count']==2 and g['additional_target_link_candidate_count']==0

def test_alias_match():
    g=run(grant(alias_project(),count=2,provider='${aws.slot}'),aliases=True)
    assert g['additional_target_link_candidate_count']==2

def test_dynamic_count():
    d=exported();consumer(d)['count']=2
    grant(d,ref='${module.consumer[count.index].principal}',count=2)
    p=P.replace('consumer.','consumer[1].');t=T.replace('consumer.','consumer[1].')
    g=run(d,p,t,modules=True,dynamic=True)
    assert g['additional_target_link_candidate_count']==1 and g['unresolved_target_declaration_count']==2
    assert run(d,p,t,modules=True)['additional_target_link_candidate_count']==0

def test_dynamic_each():
    d=exported();consumer(d)['for_each']={'blue':1,'green':2}
    grant(d,ref='${module.consumer[each.key].principal}',for_each={'blue':1,'green':2})
    p=P.replace('consumer.','consumer["blue"].');t=T.replace('consumer.','consumer["blue"].')
    g=run(d,p,t,modules=True,dynamic=True)
    assert g['additional_target_link_candidate_count']==1 and g['unresolved_target_declaration_count']==2

def test_module_call_context():
    d=external();consumer(d)['count']=2;extra=d['main.tf']['module'][-1]['extra'];extra['count']=2;extra['principal']='${module.consumer[count.index].principal}'
    p=P.replace('consumer.','consumer[1].');t=T.replace('consumer.','consumer[1].')
    g=run(d,p,t,modules=True,dynamic=True)
    assert g['additional_target_link_candidate_count']==1 and g['unresolved_target_declaration_count']==2

def test_output_has_no_iteration_context():
    d=grant(repeated_target(),count=2);d['consumer/main.tf']['output'][0]['principal']['value']='${aws_iam_role.p[count.index].name}'
    assert select(d,dynamic=True)['additional_target_link_candidate_count']==0

def test_limit():
    d=exported()
    for i in range(24):
        d['main.tf'].setdefault('resource',[]).append({'aws_iam_role_policy_attachment':{'extra_'+str(i):{'role':'${module.consumer.principal}','count':128}}})
    g=run(d);assert g['additional_target_link_candidate_count'] is None and g['unresolved_target_declaration_count'] is None
    assert 'OUTSIDE_IAM_INSTANCE_COVERAGE_LIMIT' in g['reason_codes']

def test_legacy_unchanged():
    assert select(grant(repeated_target(),count=2),instances=False)['reason_codes']==['SELECTED_SCOPE_MODE_UNSUPPORTED']
    assert run(grant(exported(),count=2),instances=False)['unresolved_target_declaration_count']==1

def test_flag():
    with pytest.raises(ValueError,match='project grant instance mode'):
        compose_multilevel_iam_policy_zip(entry(exported()),P,T,C,REQ,root='.',check_project_grant_instances=True)

def test_real_parser():
    d={'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
resource "aws_iam_role_policy_attachment" "extra" {
 count = 2
 role = module.consumer.principal
 policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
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
output "principal" { value = aws_iam_role.p.name }
'''}
    assert run(d)['additional_target_link_candidate_count']==2
