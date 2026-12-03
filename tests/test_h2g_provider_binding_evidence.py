import copy
import json
import pytest
from backend.iac.provider_binding_evidence import compare_provider_bindings
from backend.iac.provider_schema_audit import AWS
from test_h2g_provider_schema_audit import fixture


def inputs():
    p,s=fixture(); cfg=p['configuration']; root=cfg['root_module']; data=copy.deepcopy(root['module_calls']['unused']['module']['resources'][1]); root['resources'].append(data); cfg['provider_config']['opaque!2'].pop('module_address')
    h=[{'resource':[{'aws_vpc':{'v':{'cidr_block':'private-value'}}}], 'data':[{'aws_vpc':{'v':{'provider':'${aws.second}','id':'private-value'}}}]},
       {'terraform':[{'required_providers':[{'aws':{'source':'"hashicorp/aws"'}}]}], 'provider':[{'aws':{'alias':'"second"','region':'private-value'}}]}]
    return h,p,s


def compare(h,p,s):
    before=copy.deepcopy((h,p,s)); out=compare_provider_bindings(h,p,s)
    assert (h,p,s)==before and not out['session_admission_changed'] and out['data_lookup']=='NOT_PERFORMED'
    assert 'private-value' not in json.dumps(out) and 'opaque!' not in json.dumps(out)
    return out,{r['address']:r for r in out['rows']}


def test_root_comparison_and_module_pending():
    h,p,s=inputs();out,rows=compare(h,p,s)
    assert out['counts']=={'DECLARATION_MATCH':2,'DIFFERENT':0,'NOT_COMPARABLE':2}
    assert out['module_scope_pending'] and rows['data.aws_vpc.v']['data_value']=='NOT_OBSERVED'
    assert 'HCL_MODULE_SCOPE_NOT_SUPPLIED' in rows['module.unused.data.aws_vpc.v']['findings']
    assert rows['module.unused.data.aws_vpc.v']['plan_activity']=='LITERAL_ZERO_DECLARATION'


@pytest.mark.parametrize('case,issue,status',[
    ('different','PROVIDER_ALIAS_DIFFERENT','DIFFERENT'),('missing_alias','HCL_ALIAS_NOT_DECLARED','NOT_COMPARABLE'),
    ('quoted_ref','PROVIDER_REFERENCE_UNSUPPORTED','NOT_COMPARABLE'),('expression','PROVIDER_REFERENCE_UNSUPPORTED','NOT_COMPARABLE'),
    ('missing_source','AWS_SOURCE_NOT_EXPLICITLY_DECLARED','NOT_COMPARABLE'),('foreign_source','AWS_SOURCE_UNSUPPORTED','NOT_COMPARABLE'),
    ('scoped','PLAN_ROOT_PROVIDER_NOT_EVIDENCED','NOT_COMPARABLE'),('foreign_plan','PLAN_ROOT_PROVIDER_NOT_EVIDENCED','NOT_COMPARABLE'),
    ('missing_key','PLAN_ROOT_PROVIDER_NOT_EVIDENCED','NOT_COMPARABLE'),('bad_alias','PLAN_ALIAS_UNSUPPORTED','NOT_COMPARABLE'),
    ('duplicate_identity','PLAN_PROVIDER_IDENTITY_AMBIGUOUS','NOT_COMPARABLE'),('missing_plan','PLAN_DECLARATION_MISSING','NOT_COMPARABLE'),
    ('missing_hcl','HCL_DECLARATION_MISSING','NOT_COMPARABLE'),('null_scope','PLAN_ROOT_PROVIDER_NOT_EVIDENCED','NOT_COMPARABLE')])
def test_binding_cases(case,issue,status):
    h,p,s=inputs(); a=h[0]['data'][0]['aws_vpc']['v']; cfg=p['configuration']; ps=cfg['provider_config']; r=cfg['root_module']['resources'][1]
    if case=='different':r['provider_config_key']='opaque!1'
    if case=='missing_alias':h[1]['provider']=[]
    if case=='quoted_ref':a['provider']='"aws.second"'
    if case=='expression':a['provider']='${var.provider}'
    if case=='missing_source':h[1]['terraform']=[]
    if case=='foreign_source':h[1]['terraform'][0]['required_providers'][0]['aws']['source']='other/aws'
    if case=='scoped':ps['opaque!2']['module_address']='module.example'
    if case=='foreign_plan':ps['opaque!2']['full_name']='registry.terraform.io/other/aws'
    if case=='missing_key':r['provider_config_key']='unknown'
    if case=='bad_alias':ps['opaque!2']['alias']=True
    if case=='duplicate_identity':ps['other-key']=copy.deepcopy(ps['opaque!2'])
    if case=='missing_plan':cfg['root_module']['resources'].pop()
    if case=='missing_hcl':h[0]['data']=[]
    if case=='null_scope':ps['opaque!2']['module_address']=None
    _,rows=compare(h,p,s);row=rows['data.aws_vpc.v'];assert row['status']==status and issue in row['findings'],row


@pytest.mark.parametrize('case',['duplicate_provider','duplicate_requirement','duplicate_resource','invalid_alias','bad_document','too_many_docs','bad_block'])
def test_invalid_hcl(case):
    h,p,s=inputs()
    if case=='duplicate_provider':h[1]['provider']*=2
    if case=='duplicate_requirement':h[1]['terraform']*=2
    if case=='duplicate_resource':h[0]['resource']*=2
    if case=='invalid_alias':h[1]['provider'][0]['aws']['alias']='${var.alias}'
    if case=='bad_document':h.append(None)
    if case=='too_many_docs':h*=33
    if case=='bad_block':h[0]['resource']=[None]
    with pytest.raises(ValueError):compare_provider_bindings(h,p,s)


def test_schema_issue_separate_from_binding():
    h,p,s=inputs();p['configuration']['root_module']['resources'][1]['schema_version']=99
    _,rows=compare(h,p,s);row=rows['data.aws_vpc.v'];assert row['provider_binding']=='DECLARATION_MATCH' and row['schema_comparison']=='NOT_COMPARABLE'


def test_real_hcl():
    import hcl2
    _,p,s=inputs();h=[hcl2.loads('''terraform {
      required_providers {
        aws = { source = "hashicorp/aws" }
      }
    }
    provider "aws" {
      alias = "second"
      region = "private-value"
    }
    resource "aws_vpc" "v" { cidr_block = "private-value" }
    data "aws_vpc" "v" { provider = aws.second }
    ''')]
    out,_=compare(h,p,s);assert out['counts']['DECLARATION_MATCH']==2,out


@pytest.mark.parametrize('case',['good','duplicate','override','cross_directory','invalid_json'])
def test_cli(case,monkeypatch,tmp_path,capsys):
    import sys
    from types import SimpleNamespace
    from scripts.audit_terraform_provider_bindings import main
    h,p,s=inputs(); a=tmp_path/'a.tf';b=tmp_path/'b.tf';a.write_text(json.dumps(h[0]));b.write_text(json.dumps(h[1]));plan=tmp_path/'plan.json';schema=tmp_path/'schema.json';plan.write_text(json.dumps(p));schema.write_text(json.dumps(s));monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    if case=='duplicate':b=a
    if case=='override':b=b.rename(tmp_path/'b_override.tf')
    if case=='cross_directory':(tmp_path/'other').mkdir();b=b.rename(tmp_path/'other/b.tf')
    if case=='invalid_json':plan.write_text('{"x":1,"x":2}')
    rc=main(['--hcl',str(a),'--hcl',str(b),'--plan',str(plan),'--schema',str(schema)]);out=capsys.readouterr()
    if case=='good':
        assert rc==0;v=json.loads(out.out);assert v['counts']['DECLARATION_MATCH']==2 and len(v['hcl_sha256'])==2 and v['hcl_scope_completeness']=='NOT_VERIFIED'
    else:assert rc==1 and not out.out and 'private-value' not in out.err
