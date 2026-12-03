import copy
import json
import pytest
from backend.iac.provider_schema_audit import audit_provider_declarations,AWS
from scripts.audit_terraform_provider_schema import main


def fixture():
    attrs={'cidr_block':{'required':True,'type':'string'},'id':{'computed':True,'type':'string'},'tags':{'optional':True,'type':['map','string']}}
    r={'address':'aws_vpc.v','mode':'managed','type':'aws_vpc','name':'v','provider_config_key':'opaque!1','schema_version':0,'expressions':{'cidr_block':{'constant_value':'private-value'}}}
    data={'address':'data.aws_vpc.v','mode':'data','type':'aws_vpc','name':'v','provider_config_key':'opaque!2','schema_version':1,'expressions':{'id':{'references':['var.vpc_id']}}}
    plan={'format_version':'1.2','configuration':{'provider_config':{'opaque!1':{'full_name':AWS,'expressions':{'secret_key':{'constant_value':'private-value'}}},'opaque!2':{'full_name':AWS,'alias':'second','module_address':'module.example'}},'root_module':{'resources':[r],'module_calls':{'unused':{'count_expression':{'constant_value':0},'module':{'resources':[copy.deepcopy(r),data]}}}}}}
    schema={'format_version':'1.0','provider_schemas':{AWS:{'resource_schemas':{'aws_vpc':{'version':0,'block':{'attributes':attrs}}},'data_source_schemas':{'aws_vpc':{'version':1,'block':{'attributes':{'id':{'optional':True}}}}}}}}
    return plan,schema


def root(p):return p['configuration']['root_module']
def row(p):return root(p)['resources'][0]
def table(s):return s['provider_schemas'][AWS]['resource_schemas']['aws_vpc']


def test_binding_and_inactive():
    p,s=fixture();before=copy.deepcopy((p,s));out=audit_provider_declarations(p,s);a,b,c=out['rows']
    assert a['provider_identity']==b['provider_identity']!=c['provider_identity']
    assert b['address']=='module.unused.aws_vpc.v' and c['address']=='module.unused.data.aws_vpc.v'
    assert [x['activity'] for x in (a,b,c)]==['NOT_EVALUATED','LITERAL_ZERO_DECLARATION','LITERAL_ZERO_DECLARATION']
    assert all(x['schema_comparison']=='TOP_LEVEL_FIELD_NAMES_MATCH' for x in (a,b,c))
    assert c['provider_alias_present'] and c['provider_module_scoped'] and 'DATA_SOURCE_VALUE_NOT_OBSERVED' in c['findings']
    assert (p,s)==before and 'private-value' not in json.dumps(out) and 'opaque!' not in json.dumps(out)
    assert not out['session_admission_changed'] and out['provider_package_version']=='NOT_VERIFIED'


@pytest.mark.parametrize('expr,zero', [({'count_expression':{'constant_value':0}},True),({'count_expression':{'constant_value':False}},False),({'count_expression':{'references':['var.n']}},False),({'count_expression':{'constant_value':1}},False),({'for_each_expression':{'constant_value':{}}},True),({'for_each_expression':{'constant_value':[]}},False),({'for_each_expression':{'references':['var.m']}},False),({},False)])
def test_activity(expr,zero):
    p,s=fixture();call=root(p)['module_calls']['unused'];del call['count_expression'];call.update(expr)
    assert (audit_provider_declarations(p,s)['rows'][1]['activity']=='LITERAL_ZERO_DECLARATION') is zero


@pytest.mark.parametrize('case,expected', [('unknown_key','PROVIDER_KEY_MISSING_OR_UNKNOWN'),('foreign','PROVIDER_SOURCE_NOT_AWS'),('missing_type','RESOURCE_SCHEMA_MISSING'),('version','RESOURCE_SCHEMA_VERSION_UNMATCHED'),('bool_version','RESOURCE_SCHEMA_VERSION_UNMATCHED'),('unknown_field','UNRECOGNIZED_EXPRESSION_FIELD'),('missing_required','REQUIRED_ATTRIBUTE_NOT_EVIDENCED'),('computed','COMPUTED_ONLY_FIELD_PRESENT'),('expression','EXPRESSION_SHAPE_NOT_EVIDENCED'),('nested','NESTED_BLOCK_SEMANTICS_NOT_CHECKED'),('provisioner','PROVISIONER_NOT_CHECKED')])
def test_findings(case,expected):
    p,s=fixture();r=row(p)
    if case=='unknown_key':r['provider_config_key']='missing'
    if case=='foreign':p['configuration']['provider_config']['opaque!1']['full_name']='registry.terraform.io/other/aws'
    if case=='missing_type':s['provider_schemas'][AWS]['resource_schemas']={}
    if case=='version':r['schema_version']=2
    if case=='bool_version':r['schema_version']=False
    if case=='unknown_field':r['expressions']['typo']={'constant_value':'x'}
    if case=='missing_required':r['expressions']={}
    if case=='computed':r['expressions']['id']={'constant_value':'x'}
    if case=='expression':r['expressions']['cidr_block']=None
    if case=='nested':table(s)['block']['block_types']={'rule':{}}
    if case=='provisioner':r['provisioners']=[{}]
    result=audit_provider_declarations(p,s)['rows'][0]
    assert expected in result['findings']
    if case in ('unknown_field','missing_required','computed','expression'):assert result['schema_comparison']=='TOP_LEVEL_FIELD_EVIDENCE_INCOMPLETE'
    if case in ('unknown_key','foreign','missing_type','version','bool_version'):assert result['schema_comparison']=='NOT_COMPARABLE'


@pytest.mark.parametrize('case',['plan_version','schema_version','no_config','no_schema','duplicate','wrong_address','mode','bad_module','bad_flag','bad_resource_list','both_repetition','bad_name','too_many_resources','depth'])
def test_reject(case):
    p,s=fixture();r=row(p)
    if case=='plan_version':p['format_version']='2.0'
    if case=='schema_version':s['format_version']='0.1'
    if case=='no_config':del p['configuration']
    if case=='no_schema':s['provider_schemas']={}
    if case=='duplicate':root(p)['resources'].append(copy.deepcopy(r))
    if case=='wrong_address':r['address']='aws_vpc.v[0]'
    if case=='mode':r['mode']='ephemeral'
    if case=='bad_module':root(p)['module_calls']['unused']['module']=None
    if case=='bad_flag':table(s)['block']['attributes']['id']['computed']=1
    if case=='bad_resource_list':root(p)['resources']={}
    if case=='both_repetition':r.update(count_expression={},for_each_expression={})
    if case=='bad_name':r['name']='bad.name'
    if case=='too_many_resources':root(p)['resources']=[r]*301
    if case=='depth':
        x=root(p)
        for i in range(10):
            child={};x['module_calls']={'child':{'module':child}};x=child
    with pytest.raises(ValueError):audit_provider_declarations(p,s)


def test_cli(tmp_path,capsys):
    p,s=fixture();a=tmp_path/'p.json';b=tmp_path/'s.json';a.write_text(json.dumps(p));b.write_text(json.dumps(s))
    assert main(['--plan',str(a),'--schema',str(b)])==0
    out=json.loads(capsys.readouterr().out);assert len(out['plan_sha256'])==64 and len(out['schema_sha256'])==64
    a.write_text('{"format_version":"1.0","format_version":"1.0"}')
    assert main(['--plan',str(a),'--schema',str(b)])==1
    assert capsys.readouterr().out==''
