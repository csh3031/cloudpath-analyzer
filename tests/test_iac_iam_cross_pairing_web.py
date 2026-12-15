"""One explicit suggestion workflow across cross-Module API modes."""
import copy
import json
import sys
from types import SimpleNamespace
from urllib.request import Request
from urllib.error import HTTPError
import pytest
from rc41_spawned_parser import spawned_synthetic_parser
from backend.iac import iam_cross_module_policy as links
from backend.iac import iam_pairing_web as pairing
from test_iac_iam_module_policy import entry
from test_iac_iam_ui import server_url
import test_iac_iam_cross_module_policy as root_child
import test_iac_iam_child_input_policy as child_input
import test_iac_iam_sibling_policy as sibling
import test_iac_iam_forwarding_aliases as aliases
import test_iac_iam_forwarding_resources as repeated
import test_iac_iam_iteration_forwarding as iteration

@pytest.fixture(autouse=True)
def synthetic(monkeypatch, request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules, 'hcl2', SimpleNamespace(loads=json.loads))


def body(mode, d, principal):
    return dict(mode=mode, input_identity='ctx', root='.', project_file=entry(d), principal_address=principal)


def run(mode, d, principal):
    before = copy.deepcopy(d)
    out = pairing.suggest_iam_pairs(body(mode,d,principal), 'ctx')
    assert d == before
    assert out['authorization_status']=='NOT_EVALUATED' and out['complete'] is False
    assert out['inventory_registration']=='NOT_PERFORMED'
    assert all(v not in repr(out) for v in ('Statement','example-bucket','123456789012'))
    return out


@pytest.mark.parametrize('mode,fixture,p,t,c', [
    ('ROOT_CHILD_OUTPUT',root_child.project,root_child.P,root_child.T,root_child.C),
    ('CHILD_POLICY_INPUT',child_input.project,child_input.P,child_input.T,child_input.C),
    ('CROSS_MODULE',sibling.project,sibling.P,sibling.T,sibling.C),
    ('CROSS_MODULE',aliases.sample,sibling.P,sibling.T,sibling.C),
])
def test_link_only(mode,fixture,p,t,c,monkeypatch):
    def forbidden(*a,**k):
        raise AssertionError('Pairing must not evaluate policies')
    monkeypatch.setattr(links,'compose_hcl_iam_policies',forbidden)
    assert run(mode,fixture(),p)['selections']==[{'policy':c,'attachment':t}]


def test_nested():
    d=sibling.project();d['wrap/main.tf']=d.pop('main.tf')
    for call in d['wrap/main.tf']['module']:
        for attrs in call.values(): attrs['source']='../'+attrs['source'][2:]
    d['main.tf']={'module':[{'wrap':{'source':'./wrap'}}]}
    assert run('CROSS_MODULE',d,'module.wrap.'+sibling.P)['selections']==[
        {'policy':'module.wrap.'+sibling.C,'attachment':'module.wrap.'+sibling.T}]

@pytest.mark.parametrize('suffix,field',[('[1]','count'),('["blue"]','each')])
def test_repeated(suffix,field):
    if field=='count':
        d=repeated.repeated();sibling.att(d)['role']='${aws_iam_role.p[count.index].name}'
    else:
        d=iteration.keyed();
        for attrs in (sibling.role(d),sibling.att(d),repeated.selected(d)):
            attrs['for_each']={'blue':'x'}
        sibling.output(d)['value']='${aws_iam_policy.selected["blue"].arn}'
    assert run('CROSS_MODULE',d,sibling.P+suffix)['selections']==[
        {'policy':sibling.C+suffix,'attachment':sibling.T+suffix}]


def test_repeated_modules_aliases():
    d=aliases.sample();sibling.consumer(d)['count']=sibling.producer(d)['count']=2
    sibling.consumer(d)['policy_arn']='${module.producer[count.index].arn}'
    assert run('CROSS_MODULE',d,sibling.P.replace('consumer.','consumer[1].'))['selections']==[
        {'policy':sibling.C.replace('producer.','producer[1].'),'attachment':sibling.T.replace('consumer.','consumer[1].')}]

@pytest.mark.parametrize('case',['sensitive','wrong_provider','wrong_role','wrong_output','missing_index','unresolved_module','remote','tfvars','duplicate','limit','missing_principal'])
def test_conservative(case):
    d=sibling.project();p=sibling.P
    if case=='sensitive': sibling.output(d)['sensitive']=True
    elif case=='wrong_provider':
        d=aliases.sample();repeated.selected(d).pop('provider')
    elif case=='wrong_role': sibling.att(d)['role']='${aws_iam_role.other.name}'
    elif case=='wrong_output': sibling.output(d)['value']='${aws_iam_policy.selected.id}'
    elif case=='missing_index': d=repeated.repeated();p+='[9]'
    elif case=='unresolved_module': sibling.producer(d)['count']='${var.n}'
    elif case=='remote': sibling.producer(d)['source']='hashicorp/other/aws'
    elif case=='tfvars': d['producer/terraform.tfvars']='x=1'
    elif case=='duplicate': d['consumer/main.tf']['resource'].append({'aws_iam_role_policy_attachment':{'other':copy.deepcopy(sibling.att(d))}})
    elif case=='limit':
        for i in range(33): d['producer/main.tf']['resource'].append({'aws_iam_policy':{'extra'+str(i):{}}})
    else:p='module.consumer.aws_iam_role.missing'
    out=run('CROSS_MODULE',d,p);assert out['selections']==[]
    reasons={'duplicate':'AMBIGUOUS_LINKS','limit':'PAIR_SEARCH_LIMIT','unresolved_module':'MODULE_SCOPE_UNRESOLVED','remote':'MODULE_SCOPE_UNRESOLVED','tfvars':'MODULE_SCOPE_UNRESOLVED','missing_index':'PRINCIPAL_NOT_DISCOVERED','missing_principal':'PRINCIPAL_NOT_DISCOVERED'}
    assert out['reason_code']==reasons.get(case,'NO_VERIFIED_LINK')
    if case in ('duplicate','limit','unresolved_module','remote','tfvars'):assert out['status']=='MANUAL_SELECTION_REQUIRED'


def test_cache(monkeypatch):
    d=sibling.project();d['producer/main.tf']['resource'].append({'aws_iam_policy':{'other':{}}})
    original=pairing._root_policy_sources;calls=[]
    def counted(files):
        calls.append(tuple(files));return original(files)
    monkeypatch.setattr(pairing,'_root_policy_sources',counted)
    def forbidden(*a,**kw):raise AssertionError('Repeated parsing in link verification')
    monkeypatch.setattr(links,'_root_policy_sources',forbidden)
    assert len(run('CROSS_MODULE',d,sibling.P)['selections'])==1
    assert len(calls)==len(set(calls))==3


def test_stale_and_extra_fields():
    b=body('CROSS_MODULE',sibling.project(),sibling.P)
    with pytest.raises(ValueError): pairing.suggest_iam_pairs(b,'changed')
    b['request_json']='{}'
    with pytest.raises(ValueError): pairing.suggest_iam_pairs(b,'ctx')


def test_http(server_url, spawned_synthetic_parser):
    base,opener,app=server_url;before=app.context()
    b=body('CROSS_MODULE',sibling.project(),sibling.P);b['input_identity']=before['input_identity']
    headers={'Origin':base,'X-CloudPath-Token':before['token'],'Content-Type':'application/json'}
    with opener.open(Request(base+'/api/iac-iam-pairing',json.dumps(b).encode(),headers)) as r:
        assert json.load(r)['selections']==[{'policy':sibling.C,'attachment':sibling.T}]
    for h in [{'Origin':'http://other.example'},{'X-CloudPath-Token':'wrong'}]:
        with pytest.raises(HTTPError) as e:opener.open(Request(base+'/api/iac-iam-pairing',json.dumps(b).encode(),{**headers,**h}))
        assert e.value.code==403
    assert app.context()==before


def test_real_parser():
    d={'main.tf':'''module "producer" { source = "./producer" }
module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
''','producer/main.tf':'''resource "aws_iam_policy" "selected" { policy = "{}" }
output "arn" { value = aws_iam_policy.selected.arn }
''','consumer/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
'''}
    assert run('CROSS_MODULE',d,sibling.P)['selections']==[{'policy':sibling.C,'attachment':sibling.T}]
