"""Offline H2 integrated B: declaration gaps and policy projection safeguards."""
import copy
import json
import pytest
from backend.iac.module_provider_evidence import compare_module_providers
from backend.iac.integrated_declaration_evidence import correlate, integrated_comparison
from backend.iac.plan_adapter import load_plan, UNKNOWN
from backend.iac.cross_input_audit import compare_snapshots, HCL, PLAN
from test_h2g_module_provider_evidence import inputs
from test_h2g_integrated_declaration_evidence import pair, entry
from test_local_modules import expand, mod, resource
from test_upload_snapshot import _indexed_doc, _h2c_snapshot
from test_cross_input_audit import snap
from test_iac_common_model import r
from test_plan_adapter import row, raw


def declaration(case, h, p, s, address='module.unused.aws_vpc.v'):
    before=copy.deepcopy((h,p,s))
    out=compare_module_providers(h,p,s)
    assert (h,p,s)==before
    assert out['data_lookup']=='NOT_PERFORMED' and out['actual_aws']=='NOT_PERFORMED' and not out['session_admission_changed']
    assert 'private-value' not in json.dumps(out) and 'opaque!' not in json.dumps(out)
    return next(x for x in out['rows'] if x['address']==address)


@pytest.mark.parametrize('repeat,activity', [({'count':0},'LITERAL_ZERO_DECLARATION'),({'for_each':{}},'LITERAL_ZERO_DECLARATION'),({'count':False},'NOT_EVALUATED'),({'count':'${var.n}'},'NOT_EVALUATED'),({'count':1},'NOT_EVALUATED'),({'for_each':[]},'NOT_EVALUATED'),({'count':0,'for_each':{}},'NOT_EVALUATED')])
def test_independent_hcl_activity(repeat,activity):
    h,p,s=inputs(); call=h['.'][0]['module'][0]['unused'];call.pop('count');call.update(repeat)
    for a in ('module.unused.aws_vpc.v','module.unused.data.aws_vpc.v'):
        result=declaration('activity',h,p,s,a);assert result['hcl_activity']==activity
        assert result['plan_activity']=='LITERAL_ZERO_DECLARATION'


@pytest.mark.parametrize('mode',['managed','data'])
@pytest.mark.parametrize('bad',['unknown_field','computed_field','dynamic','required_field'])
def test_inactive_template_schema(mode,bad):
    h,p,s=inputs();child=h['child'][0]
    if mode=='managed': attrs=child['resource'][0]['aws_vpc']['v']; attrs['cidr_block']='10.0.0.0/16';addr='module.unused.aws_vpc.v'
    else:
        attrs=child['data'][0]['aws_vpc']['v'];attrs['id']='${var.secret}';addr='module.unused.data.aws_vpc.v'
        table=s['provider_schemas']['registry.terraform.io/hashicorp/aws']['data_source_schemas']['aws_vpc']['block']['attributes'];table['id']={'required':True};table['computed']={'computed':True}
    if bad=='unknown_field':attrs['private_field']='private-value';expected='UNRECOGNIZED_FIELD'
    elif bad=='computed_field':attrs['computed' if mode=='data' else 'id']='private-value';expected='COMPUTED_ONLY_FIELD_PRESENT'
    elif bad=='dynamic':attrs['dynamic']=[{'bad':{'for_each':[],'content':[]}}];expected='DYNAMIC_DECLARATION_UNSUPPORTED'
    else:attrs.pop('id' if mode=='data' else 'cidr_block');expected='REQUIRED_ATTRIBUTE_MISSING'
    result=declaration(bad,h,p,s,addr)
    assert result['hcl_schema_comparison']=='STATIC_TEMPLATE_FIELD_GAPS' and expected in result['hcl_template_findings']
    assert result['data_value']==('NOT_OBSERVED' if mode=='data' else 'NOT_APPLICABLE')


@pytest.mark.parametrize('mode',['managed','data'])
def test_zero_with_visible_instance(mode):
    h,p,s=inputs();prefix='data.' if mode=='data' else ''
    p['configuration']['root_module']['module_calls']['unused']['count_expression']={'constant_value':1}
    a='module.unused[0].'+prefix+'aws_vpc.v';p['planned_values']={'root_module':{'child_modules':[{'address':'module.unused[0]','resources':[{'address':a,'mode':mode}]}]}}
    result=declaration(mode,h,p,s,'module.unused.'+prefix+'aws_vpc.v')
    assert result['status']=='NOT_COMPARABLE' and 'HCL_ZERO_WITH_VISIBLE_INSTANCE' in result['findings']


@pytest.mark.parametrize('field,value',[('type','aws_subnet'),('name','other'),('provider_name','foreign/provider'),('mode','data')])
def test_instance_metadata_mismatch(field,value):
    h,p,s,*_=pair();p['planned_values']['root_module']['resources'][0][field]=value
    out=compare_module_providers(h,p,s,projected_plan_addresses=['aws_vpc.v'])
    assert out['unsupported_instance_entries']==1 and out['projected_plan_identity']=='MANAGED_ADDRESS_SET_NOT_MATCHED'


@pytest.mark.parametrize('address,expected',[('aws_vpc.v','VISIBLE_MANAGED_ADDRESS_SET_MATCH'),('aws_vpc.v[1]','MANAGED_ADDRESS_SET_NOT_MATCHED'),('aws_vpc.v["different"]','MANAGED_ADDRESS_SET_NOT_MATCHED')])
def test_projected_address_set(address,expected):
    h,p,s,l,b=pair();p['planned_values']['root_module']['resources'][0]['address']=address
    out=compare_module_providers(h,p,s,projected_plan_addresses=[x.id for x in b[0]])
    assert out['projected_plan_identity']==expected
    c=correlate(l,b,out)
    assert ('VISIBLE_PLAN_PROJECTED_ADDRESS_SET_DIFFER' in c['reasons'])==(expected!='VISIBLE_MANAGED_ADDRESS_SET_MATCH')
    assert 'different' not in json.dumps(out)


@pytest.mark.parametrize('mode',['field','address','zero','good'])
def test_comparison_gate(mode,monkeypatch):
    from backend.iac import integrated_declaration_evidence as mod
    import sys
    from types import SimpleNamespace
    h,p,s,l,b=pair();a=h['.'][0]['resource'][0]['aws_vpc']['v']
    if mode=='field':a['typo']='private-value'
    if mode=='address':p['planned_values']['root_module']['resources'][0]['address']='aws_vpc.v[1]'
    if mode=='zero':a['count']=0
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));calls=[]
    monkeypatch.setattr(mod,'compare_direct_sessions',lambda *args:calls.append(args) or {'status':'ENGINE_RESULT'})
    out=integrated_comparison(l,b,[entry('main.tf',json.dumps(h['.'][0]).encode())],json.dumps(p).encode(),s,session={})
    assert bool(calls)==(mode=='good') and out['direct_session']['status']==('ENGINE_RESULT' if mode=='good' else 'NOT_COMPARABLE')
    assert out['connectivity']=='NOT_EVALUATED' and 'private-value' not in json.dumps(out)


@pytest.mark.parametrize('repeat',[{'count':0},{'for_each':{}}])
@pytest.mark.parametrize('kind',['dynamic','provider','clean'])
def test_zero_resource_syntax_gate(repeat,kind,monkeypatch):
    d=_indexed_doc();attrs=dict(repeat,cidr_block='10.0.0.0/16')
    if kind=='dynamic':attrs['dynamic']=[{'x':{'for_each':[],'content':[]}}]
    if kind=='provider':attrs['provider']='${aws.other}'
    d['resource'].append(resource('aws_vpc','inactive',**attrs))
    rr,_,ss=_h2c_snapshot(d,monkeypatch)
    assert not any(x.id.startswith('aws_vpc.inactive') for x in rr)
    assert ss['analysis_restricted']==(kind!='clean'),ss
    if kind!='clean': assert any(x.startswith('Inactive resource declaration: ') for x in ss['warnings'])


@pytest.mark.parametrize('case',['duplicate','nonaws','provider','malformed','count','valid'])
def test_inactive_data_source_diagnostics(case):
    a={'id':'${file("private-value")}'}; typ='aws_vpc';data=[{typ:{'v':a}}]
    if case=='duplicate':data*=2;code='duplicate data declaration'
    elif case=='nonaws':data=[{'other_vpc':{'v':a}}];code='non-AWS data source unsupported'
    elif case=='provider':a['provider']='${var.provider}';code='data provider binding unresolved'
    elif case=='malformed':data=[{'aws_vpc':None}];code='invalid data declaration'
    elif case=='count':a['count']=-1;code='data declaration: INVALID_LITERAL_COUNT'
    else:code='data source lookup not performed'
    d={'main.tf':{'module':[mod('unused','./unused',count=0),mod('active','./active')]},'unused/main.tf':{'data':data},'active/main.tf':{'resource':[resource('aws_vpc','v',cidr_block='10.0.0.0/16')]}}
    before=copy.deepcopy(d);rr,_,warnings,_=expand(d)
    assert d==before and [x.id for x in rr]==['module.active.aws_vpc.v']
    assert 'Empty local Module '+code in warnings and 'private-value' not in repr(warnings)


@pytest.mark.parametrize('typ,field,rule', [('aws_security_group','ingress',{'protocol':'tcp','from_port':443,'to_port':443,'cidr_blocks':['192.0.2.0/24']}),('aws_network_acl','ingress',{'protocol':'tcp','from_port':443,'to_port':443,'cidr_block':'192.0.2.0/24','rule_no':100,'action':'allow'}),('aws_route_table','route',{'cidr_block':'192.0.2.0/24','gateway_id':'local'})])
@pytest.mark.parametrize('variant',['unknown','nested','description','null_unknown','valid'])
def test_plan_policy_shape(typ,field,rule,variant):
    rule=copy.deepcopy(rule);expected=variant in ('unknown','nested')
    if variant=='unknown':rule['unmodeled_policy']='private-value'
    if variant=='nested':rule['from_port']={'unexpected':'private-value'}
    if variant=='description':rule['description']='private-value'
    if variant=='null_unknown':rule['unmodeled_policy']=None
    v=row(typ,'x',{'id':'demo-id',field:[rule]});doc={'format_version':'1.2','complete':True,'planned_values':{'root_module':{'resources':[v]}},'resource_changes':[{'address':v['address'],'mode':'managed','change':{'actions':['no-op'],'after_unknown':{},'after_sensitive':{}}}]}
    before=copy.deepcopy(doc);rs,_,ss=load_plan(raw(doc));assert doc==before
    assert (rs[0].attributes[field]==UNKNOWN)==expected
    assert ('Unsupported planned policy field or shape' in ss['warnings'])==expected
    assert 'private-value' not in repr((rs,ss))
    if expected:assert ss['analysis_restricted'] and ss['plan_attribute_status'][0]['attributes'][field]=='UNRESOLVED_REFERENCE_OR_VALUE'
