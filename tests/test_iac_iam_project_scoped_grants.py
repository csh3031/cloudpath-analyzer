"""Explicit scoped project target links remain non-authoritative."""
import copy
import pytest
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_project_grant_links import parser, exported, grant, external
from test_iac_iam_sibling_policy import P,T,C,consumer
from test_iac_iam_module_policy import entry,REQ
from test_iac_iam_forwarding_aliases import sample
from test_iac_iam_indexed_forwarding import select

def run(d,p=P,t=T,c=C,repeat=False,aliases=False,enabled=True,**kwargs):
    old=copy.deepcopy(d)
    flags=dict(root='.',explicit_repeated_modules=repeat,explicit_provider_aliases=aliases,
        check_selection_coverage=True,check_project_selection_coverage=True,check_project_grant_links=True,**kwargs)
    r=compose_multilevel_iam_policy_zip(entry(d),p,t,c,REQ,**flags,check_project_grant_scope=enabled)
    assert old==d and r['authorization_status']=='UNKNOWN' and not r['complete']
    g=r['project_grant_links']
    assert g['status']=='UNKNOWN' and not g['effective_policy_set_complete']
    assert 'secret_marker' not in repr(g) and 'aws.slot' not in repr(g)
    return g

@pytest.mark.parametrize('mode,suffix',[('count','[1]'),('for_each','["blue"]')])
def test_selected_instance(mode,suffix):
    d=exported();consumer(d)[mode]=2 if mode=='count' else {'blue':1,'green':2}
    grant(d,ref='${module.consumer'+suffix+'.principal}')
    g=run(d,select(P,'consumer',suffix),select(T,'consumer',suffix),repeat=True)
    assert g['additional_target_link_candidate_count']==1

@pytest.mark.parametrize('ref',['${module.consumer[0].principal}','${module.consumer[2].principal}','${module.consumer.principal}','${module.consumer[count.index].principal}'])
def test_wrong_instance(ref):
    d=exported();consumer(d)['count']=2;grant(d,ref=ref)
    g=run(d,select(P,'consumer','[1]'),select(T,'consumer','[1]'),repeat=True)
    assert g['additional_target_link_candidate_count']==0 and g['unresolved_target_declaration_count']==2

@pytest.mark.parametrize('count',[0,1,2,3])
def test_external_instances(count):
    d=external();d['main.tf']['module'][-1]['extra']['count']=count
    g=run(d,repeat=True)
    assert g['additional_target_link_candidate_count']==count

def test_default_unchanged():
    d=external();assert run(d,repeat=True,enabled=False)['reason_codes']==['SELECTED_SCOPE_MODE_UNSUPPORTED']

def test_fixed_equivalent():
    d=external();assert run(d)['additional_target_link_candidate_count']==run(d,enabled=False)['additional_target_link_candidate_count']==1

def alias_project():
    d=sample();d['consumer/main.tf']['output']=[{'principal':{'value':'${aws_iam_role.p.name}'}}]
    return d

@pytest.mark.parametrize('provider,expected', [('${aws.slot}',1),('${aws}',0),('${aws.missing}',0),('${var.slot}',0), (None,0)])
def test_alias_root(provider,expected):
    d=alias_project();grant(d,**({'provider':provider} if provider is not None else {}))
    g=run(d,aliases=True)
    assert g['additional_target_link_candidate_count']==expected
    assert g['unresolved_target_declaration_count']==1-expected

def test_alias_repeat():
    d=alias_project();consumer(d)['count']=2;grant(d,ref='${module.consumer[1].principal}',provider='${aws.slot}')
    assert run(d,select(P,'consumer','[1]'),select(T,'consumer','[1]'),repeat=True,aliases=True)['additional_target_link_candidate_count']==1

def test_alias_child():
    d=alias_project();d['main.tf']['module'].append({'extra':{'source':'./extra','principal':'${module.consumer.principal}','providers':{'aws':'${aws.slot}'}}})
    d['extra/main.tf']={'variable':[{'principal':{'type':'string'}}]}
    grant(d,'extra/main.tf','${var.principal}')
    assert run(d,aliases=True)['additional_target_link_candidate_count']==1
    d['main.tf']['module'][-1]['extra']['providers']={'aws':'aws'}
    assert run(d,aliases=True)['additional_target_link_candidate_count']==0

def test_repeated_grant_unresolved():
    d=grant(exported(),count=2)
    assert run(d,repeat=True)['unresolved_target_declaration_count']==1

def test_sensitive_output():
    d=grant(exported());d['consumer/main.tf']['output'][0]['principal']['sensitive']=True
    assert run(d,repeat=True)['additional_target_link_candidate_count']==0

def test_invalid_flag():
    with pytest.raises(ValueError,match='project grant scope mode'):
        compose_multilevel_iam_policy_zip(entry(exported()),P,T,C,REQ,root='.',check_project_grant_scope=True)

def test_real_parser():
    d={'main.tf':"""module "consumer" {
 source = "./consumer"
 count = 2
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
resource "aws_iam_role_policy_attachment" "extra" {
 role = module.consumer[1].principal
 policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
""",'producer/main.tf':"""resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected.arn }
""",'consumer/main.tf':"""variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
output "principal" { value = aws_iam_role.p.name }
"""}
    assert run(d,select(P,'consumer','[1]'),select(T,'consumer','[1]'),repeat=True)['additional_target_link_candidate_count']==1
