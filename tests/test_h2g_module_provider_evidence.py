import copy,json
import pytest
from backend.iac.module_provider_evidence import compare_module_providers,declaration_address
from test_h2g_provider_schema_audit import fixture


def requirement(aliases=()):
    return {'terraform':[{'required_providers':[{'aws':{'source':'"hashicorp/aws"','configuration_aliases':['${aws.'+a+'}' for a in aliases]}}]}]}


def inputs():
    p,s=fixture();cfg=p['configuration'];cfg['provider_config']['opaque!2'].pop('module_address')
    root=requirement();root.update(provider=[{'aws':{'alias':'"second"'}}],resource=[{'aws_vpc':{'v':{}}}],module=[{'unused':{'source':'"./child"','count':0,'providers':{'aws':'${aws}','${aws.slot}':'${aws.second}'}}}])
    child=requirement(['slot']);child.update(resource=[{'aws_vpc':{'v':{}}}],data=[{'aws_vpc':{'v':{'provider':'${aws.slot}'}}}])
    return {'.':[root],'child':[child]},p,s


def run(h,p,s):
    before=copy.deepcopy((h,p,s));r=compare_module_providers(h,p,s);assert (h,p,s)==before and not r['session_admission_changed'] and r['actual_aws']=='NOT_PERFORMED' and r['data_lookup']=='NOT_PERFORMED'
    assert 'private-value' not in json.dumps(r) and 'opaque!' not in json.dumps(r)
    return r,{a['address']:a for a in r['rows']}


def test_remap_and_inactive():
    h,p,s=inputs();out,r=run(h,p,s);assert out['counts']['DECLARATION_MATCH']==3
    assert r['module.unused.data.aws_vpc.v']['plan_activity']=='LITERAL_ZERO_DECLARATION' and r['module.unused.data.aws_vpc.v']['data_value']=='NOT_OBSERVED'


@pytest.mark.parametrize('case,issue',[
 ('missing_child','MODULE_SOURCE_NOT_EVIDENCED'),('remote','MODULE_SOURCE_NOT_EVIDENCED'),('cycle','MODULE_SOURCE_NOT_EVIDENCED'),('missing_map','CHILD_ALIAS_NOT_MAPPED'),('empty_map','CHILD_ALIAS_NOT_MAPPED'),('missing_parent','PARENT_PROVIDER_UNRESOLVED'),('invalid_map','MODULE_PROVIDER_MAP_UNSUPPORTED'),('legacy','LEGACY_CHILD_PROVIDER_UNSUPPORTED'),('missing_source','AWS_SOURCE_NOT_EXPLICITLY_DECLARED'),('foreign_source','AWS_SOURCE_UNSUPPORTED'),('undeclared_alias','MODULE_PROVIDER_MAP_UNSUPPORTED'),('scoped_plan','PLAN_ROOT_PROVIDER_NOT_EVIDENCED'),('duplicate_plan','PLAN_PROVIDER_IDENTITY_AMBIGUOUS'),('missing_plan','PLAN_DECLARATION_MISSING'),('missing_hcl','HCL_DECLARATION_MISSING')])
def test_fail_closed(case,issue):
    h,p,s=inputs();root=h['.'][0];child=h['child'][0];call=root['module'][0]['unused'];cfg=p['configuration'];ps=cfg['provider_config'];pc=cfg['root_module']['module_calls']['unused']['module']
    if case=='missing_child':del h['child']
    if case=='remote':call['source']='registry/example/aws'
    if case=='cycle':call['source']='./.'
    if case=='missing_map':del call['providers']
    if case=='empty_map':call['providers']={}
    if case=='missing_parent':call['providers']['${aws.slot}']='${aws.unknown}'
    if case=='invalid_map':call['providers']['${aws.slot}']='${var.ref}'
    if case=='legacy':child['provider']=[{'aws':{}}]
    if case=='missing_source':child['terraform']=[]
    if case=='foreign_source':child['terraform'][0]['required_providers'][0]['aws']['source']='other/aws'
    if case=='undeclared_alias':child['terraform'][0]['required_providers'][0]['aws']['configuration_aliases']=[]
    if case=='scoped_plan':ps['opaque!2']['module_address']='module.unused'
    if case=='duplicate_plan':ps['dup']=copy.deepcopy(ps['opaque!2'])
    if case=='missing_plan':pc['resources'].pop()
    if case=='missing_hcl':child['data']=[]
    _,r=run(h,p,s);row=r['module.unused.data.aws_vpc.v'];assert row['status']=='NOT_COMPARABLE' and issue in row['findings'],row


def test_default_inheritance():
    h,p,s=inputs();del h['.'][0]['module'][0]['unused']['providers'];h['child'][0]=requirement();h['child'][0]['resource']=[{'aws_vpc':{'v':{}}}];p['configuration']['root_module']['module_calls']['unused']['module']['resources'].pop()
    out,r=run(h,p,s);assert out['counts']['DECLARATION_MATCH']==2


def test_multilevel_forwarding_and_different():
    h,p,s=inputs();child=h['child'][0];child['module']=[{'inner':{'source':'../leaf','providers':{'aws':'${aws.slot}'}}}];h['leaf']=[requirement()];h['leaf'][0]['resource']=[{'aws_vpc':{'v':{}}}]
    pc=p['configuration']['root_module']['module_calls']['unused']['module'];pc['module_calls']={'inner':{'module':{'resources':[copy.deepcopy(pc['resources'][0])]}}};r=pc['module_calls']['inner']['module']['resources'][0];r['provider_config_key']='opaque!2'
    out,rows=run(h,p,s);assert out['counts']['DECLARATION_MATCH']==4
    r['provider_config_key']='opaque!1';_,rows=run(h,p,s);assert rows['module.unused.module.inner.aws_vpc.v']['status']=='DIFFERENT'


@pytest.mark.parametrize('address,expected', [('aws_vpc.v[0]','aws_vpc.v'),('module.a["x"].module.b[12].data.aws_vpc.v["y"]','module.a.module.b.data.aws_vpc.v'),('module.a["secret.key"].aws_vpc.v',None),('aws_vpc.v[-1]',None),('aws_vpc.v[00]',None),('aws_vpc.v["x"].id',None),(None,None),('module.a.aws_vpc.v','module.a.aws_vpc.v')])
def test_addresses(address,expected):assert declaration_address(address)==expected


@pytest.mark.parametrize('case,status,count', [('good','VISIBLE_ADDRESS_EVIDENCE_ONLY',2),('unsupported','PARTIAL_ADDRESS_EVIDENCE',1),('wrong_scope','PARTIAL_ADDRESS_EVIDENCE',1),('zero','VISIBLE_ADDRESS_EVIDENCE_ONLY',2)])
def test_instances(case,status,count):
    h,p,s=inputs();pc=p['configuration']['root_module']['module_calls']['unused'];
    if case!='zero':pc['count_expression']={'constant_value':2}
    addresses=['module.unused[0].aws_vpc.v["alpha"]','module.unused[1].aws_vpc.v["beta"]']
    if case=='unsupported':addresses[1]='module.unused[1].aws_vpc.v["private.key"]'
    if case=='wrong_scope':addresses[1]='module.unused[0].aws_vpc.v["beta"]'
    p['planned_values']={'root_module':{'child_modules':[{'address':f'module.unused[{i}]','resources':[{'address':a,'values':{'x':'private-value'}}]} for i,a in enumerate(addresses)]}}
    out,rows=run(h,p,s);r=rows['module.unused.aws_vpc.v'];assert out['instance_evidence']==status and r['visible_instance_count']==count and 'alpha' not in json.dumps(out) and 'beta' not in json.dumps(out)
    if case=='zero':assert r['status']=='NOT_COMPARABLE' and 'PLAN_ZERO_WITH_VISIBLE_INSTANCE' in r['findings']


def test_duplicate_instance():
    h,p,s=inputs();p['planned_values']={'root_module':{'resources':[{'address':'aws_vpc.v'}]*2}}
    with pytest.raises(ValueError):run(h,p,s)


def test_actual_hcl():
    import hcl2
    _,p,s=inputs();h={'.':[hcl2.loads('''terraform { required_providers { aws = { source = "hashicorp/aws" } } }
provider "aws" { alias = "second" }
resource "aws_vpc" "v" {}
module "unused" { source = "./child"
 count = 0
 providers = { aws = aws, aws.slot = aws.second }
}''')],'child':[hcl2.loads('''terraform { required_providers { aws = { source = "hashicorp/aws", configuration_aliases = [aws.slot] } } }
resource "aws_vpc" "v" {}
data "aws_vpc" "v" { provider = aws.slot }
''')]};out,_=run(h,p,s);assert out['counts']['DECLARATION_MATCH']==3,out


@pytest.mark.parametrize('case',['good','outside','duplicate','override','symlink'])
def test_cli(case,tmp_path,monkeypatch,capsys):
    import sys
    from types import SimpleNamespace
    from scripts.audit_terraform_module_providers import main
    h,p,s=inputs();root=tmp_path/'project';root.mkdir();child=root/'child';child.mkdir();a=root/'main.tf';b=child/'main.tf';a.write_text(json.dumps(h['.'][0]));b.write_text(json.dumps(h['child'][0]));pp=tmp_path/'p.json';ss=tmp_path/'s.json';pp.write_text(json.dumps(p));ss.write_text(json.dumps(s));monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    if case=='outside':b=b.rename(tmp_path/'other.tf')
    if case=='duplicate':b=a
    if case=='override':b=b.rename(child/'override.tf')
    if case=='symlink':link=child/'link.tf';link.symlink_to(b);b=link
    rc=main(['--project-root',str(root),'--hcl',str(a),'--hcl',str(b),'--plan',str(pp),'--schema',str(ss)]);o=capsys.readouterr()
    if case=='good':assert rc==0 and json.loads(o.out)['counts']['DECLARATION_MATCH']==3
    else:assert rc==1 and not o.out


def test_source_difference():
    h,p,s=inputs();p['configuration']['root_module']['module_calls']['unused']['source']='./other';out,rows=run(h,p,s);assert out['module_source_gaps']==1 and rows['module.unused.aws_vpc.v']['status']=='NOT_COMPARABLE' and 'MODULE_SOURCE_DIFFERENT' in rows['module.unused.aws_vpc.v']['findings']


def test_instance_mode_mismatch():
    h,p,s=inputs();p['planned_values']={'root_module':{'resources':[{'address':'aws_vpc.v','mode':'data'}]}};out,rows=run(h,p,s);assert out['unsupported_instance_entries']==1 and rows['aws_vpc.v']['visible_instance_count']==0


@pytest.mark.parametrize('mapping',[{'aws':'${aws}','${aws}':'${aws}'},{'"aws"':'${aws}'},{'aws':'"aws"'},{'aws':'${var.provider}'}])
def test_ambiguous_mapping(mapping):
    h,p,s=inputs();h['.'][0]['module'][0]['unused']['providers']=mapping;_,rows=run(h,p,s);assert 'MODULE_PROVIDER_MAP_UNSUPPORTED' in rows['module.unused.aws_vpc.v']['findings']
