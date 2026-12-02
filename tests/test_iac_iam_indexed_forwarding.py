"""Exact selected repeated cross-module references; never live authority."""
import copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_module_policy import entry,REQ,ALLOW,DENY
from test_iac_iam_sibling_policy import project,P,T,C,consumer,producer
from test_iac_iam_multilevel_policy import fixture,address

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def run(d,p=P,t=T,c=C,mode=True):
    old=copy.deepcopy(d)
    r=compose_multilevel_iam_policy_zip(entry(d),p,t,c,REQ,root='.',explicit_repeated_modules=mode)
    assert old==d and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert 'Statement' not in repr(r) and 'example-bucket' not in repr(r)
    return r

def select(addr,name,suffix):return addr.replace('module.'+name+'.','module.'+name+suffix+'.')

def sample(effect=DENY):
    d=project(effect);producer(d)['count']=2;consumer(d)['policy_arn']='${module.producer[1].arn}';return d

@pytest.mark.parametrize('effect,status',[(DENY,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE')])
def test_count(effect,status):
    r=run(sample(effect),c=select(C,'producer','[1]'));assert r['selected_grant_status']==status and r['module_status']=='INDEXED_MULTILEVEL_OUTPUT_INPUT_CANDIDATE'

@pytest.mark.parametrize('suffix',['[0]','[2]','[99]','["1"]',''])
def test_wrong_selection(suffix):assert run(sample(),c=select(C,'producer',suffix))['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('value',[0,True,-1,129,1.0,'${var.n}','${file("x")}'])
def test_bad_count(value):
    d=sample();producer(d)['count']=value;assert run(d,c=select(C,'producer','[1]'))['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('key',['blue','green'])
def test_each(key):
    d=project(DENY);producer(d)['for_each']={'"blue"':'a','green':'b'};consumer(d)['policy_arn']='${module.producer["'+key+'"].arn}'
    assert run(d,c=select(C,'producer','["'+key+'"]'))['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

@pytest.mark.parametrize('mapping',[{}, {'blue':'${var.secret}'},{'blue':{},}, {'blue':1,'"blue"':2},'${var.map}'])
def test_bad_each(mapping):
    d=project();producer(d)['for_each']=mapping;consumer(d)['policy_arn']='${module.producer["blue"].arn}'
    assert run(d,c=select(C,'producer','["blue"]'))['selected_grant_status']=='UNKNOWN'

def test_both_branches():
    d=sample();consumer(d)['count']=2
    a=run(d,select(P,'consumer','[0]'),select(T,'consumer','[0]'),select(C,'producer','[1]'))
    b=run(d,select(P,'consumer','[1]'),select(T,'consumer','[1]'),select(C,'producer','[1]'))
    assert a['selected_grant_status']==b['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE' and a['selection_identity']!=b['selection_identity']

def test_nested():
    d=fixture(DENY);d['producer/main.tf']['module'][0]['leaf']['count']=2;d['producer/main.tf']['output'][0]['arn']['value']='${module.leaf[1].arn}'
    assert run(d,address(P),address(T),select(address(C),'leaf','[1]'))['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_conflict():
    d=sample();producer(d)['for_each']={'blue':1};assert run(d,c=select(C,'producer','[1]'))['selected_grant_status']=='UNKNOWN'

def test_opt_in():
    with pytest.raises(ValueError):run(sample(),c=select(C,'producer','[1]'),mode=False)

def test_mismatched_attachment():
    d=sample();consumer(d)['count']=2
    with pytest.raises(ValueError):run(d,select(P,'consumer','[0]'),select(T,'consumer','[1]'),select(C,'producer','[1]'))

def test_self_call():
    with pytest.raises(ValueError,match='Self-referential'):run(sample(),select(P,'consumer','[0]'),select(T,'consumer','[0]'),C.replace('producer','consumer[1]'))

def test_real_parser():
    d={'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer[1].arn
}
module "producer" { source = "./producer"\n count = 2 }
''','producer/main.tf':'''resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected.arn }
''','consumer/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
'''}
    assert run(d,c=select(C,'producer','[1]'))['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
