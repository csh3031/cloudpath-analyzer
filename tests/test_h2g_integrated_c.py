"""Offline provider context and supplied data source evidence, not live lookup."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.module_provider_evidence import compare_module_providers
from backend.iac.integrated_declaration_evidence import correlate, integrated_comparison
from backend.iac.upload_snapshot import root_provider_scope_issues, load_snapshot
from backend.iac.plan_adapter import load_plan
from test_h2g_integrated_declaration_evidence import pair, entry
from test_h2g_module_provider_evidence import inputs
from test_plan_session import fixture, get
from test_plan_adapter import raw


def data_inputs():
    h,p,s=inputs(); child=h['child'][0]; call=h['.'][0]['module'][0]['unused']; call['count']=1
    pc=p['configuration']['root_module']['module_calls']['unused'];pc['count_expression']={'constant_value':1}
    addr='module.unused[0].data.aws_vpc.v'; row={'address':addr,'type':'aws_vpc','mode':'data','name':'v','provider_name':'registry.terraform.io/hashicorp/aws','values':{'id':'vpc-example','cidr_block':'192.0.2.0/24'},'sensitive_values':{}}
    s['provider_schemas'][row['provider_name']]['data_source_schemas']['aws_vpc']['block']['attributes']['cidr_block']={'computed':True,'type':'string'}
    p['planned_values']={'root_module':{'child_modules':[{'address':'module.unused[0]','resources':[row]}]}}
    c={'address':addr,'mode':'data','type':'aws_vpc','name':'v','provider_name':row['provider_name'],'change':{'actions':['no-op'],'after':copy.deepcopy(row['values']),'after_sensitive':{},'after_unknown':{}}}
    p['resource_changes']=[c]
    return h,p,s,row,c


@pytest.mark.parametrize('case,state',[
 ('valid','SUPPLIED_PLAN_VALUE'),('pending','PENDING_READ'),('masked','SENSITIVE'),('masked_change','SENSITIVE'),('schema_sensitive','SENSITIVE'),('unknown','UNKNOWN_AFTER_APPLY'),('whole_unknown','UNKNOWN_AFTER_APPLY'),('missing','NOT_PROVIDED'),('null','NOT_PROVIDED'),('mismatch','INCONSISTENT'),('presence_mismatch','INCONSISTENT'),('missing_change','INSUFFICIENT_METADATA'),('duplicate_change','INSUFFICIENT_METADATA'),('missing_mask','INSUFFICIENT_METADATA'),('invalid_mask','INSUFFICIENT_METADATA'),('list_mask','INSUFFICIENT_METADATA'),('nested_scalar_mask','INSUFFICIENT_METADATA'),('missing_after','INSUFFICIENT_METADATA'),('unsupported_action','INSUFFICIENT_METADATA'),('wrong_change_type','INSUFFICIENT_METADATA'),('wrong_id_type','UNSUPPORTED_VALUE'),('invalid_id','UNSUPPORTED_VALUE'),('template','UNSUPPORTED_VALUE'),('missing_schema','INSUFFICIENT_METADATA'),('missing_provider','INSUFFICIENT_METADATA')])
def test_supplied_data_status(case,state):
    h,p,s,r,c=data_inputs(); a=c['change']; field='id'; attrs=s['provider_schemas'][r['provider_name']]['data_source_schemas']['aws_vpc']['block']['attributes']
    if case=='pending':a['actions']=['read']
    if case=='masked':r['sensitive_values']={field:True}
    if case=='masked_change':a['after_sensitive']={field:True}
    if case=='schema_sensitive':attrs[field]['sensitive']=True
    if case=='unknown':a['after_unknown']={field:True}
    if case=='whole_unknown':a['after_unknown']=True
    if case=='missing':del r['values'][field];del a['after'][field]
    if case=='null':r['values'][field]=a['after'][field]=None
    if case=='mismatch':a['after'][field]='vpc-other'
    if case=='presence_mismatch':del a['after'][field]
    if case=='missing_change':p['resource_changes']=[]
    if case=='duplicate_change':p['resource_changes'].append(copy.deepcopy(c))
    if case=='missing_mask':del a['after_unknown']
    if case=='invalid_mask':a['after_unknown']={field:'false'}
    if case=='list_mask':r['sensitive_values']=[True]
    if case=='nested_scalar_mask':a['after_unknown']={field:[]}
    if case=='missing_after':del a['after']
    if case=='unsupported_action':a['actions']=['create']
    if case=='wrong_change_type':c['type']='aws_subnet'
    if case=='wrong_id_type':r['values'][field]=a['after'][field]='sg-private'
    if case=='invalid_id':r['values'][field]=a['after'][field]='private-value'
    if case=='template':r['values'][field]=a['after'][field]='${var.private}'
    if case=='missing_schema':del attrs[field]
    if case=='missing_provider':del r['provider_name'];del c['provider_name']
    before=copy.deepcopy((h,p,s));result=compare_module_providers(h,p,s);assert before==(h,p,s)
    row=next(x for x in result['rows'] if x['mode']=='data'); ev=row['plan_data_field_evidence']
    assert ev['instance_count']==1 and ev['field_status_counts'][field]=={state:1},ev
    assert row['data_value']=='NOT_OBSERVED' and not ev['usable_as_managed_identity'] and not ev['live_observation']
    assert row['provider_scope']=='DECLARED_ALIAS' and row['provider_partition'] is not None
    assert all(v not in json.dumps(result) for v in ('vpc-example','192.0.2.0/24','private-value','sg-private','var.private','module.unused[0]','opaque!'))


@pytest.mark.parametrize('case',['same_alias','mismatch','default'])
def test_provider_partition_and_projection(case,monkeypatch):
    h,p,s,l,b=pair();r=p['configuration']['root_module']['resources'][0];hr=h['.'][0]['resource'][0]['aws_vpc']['v']
    if case in ('same_alias','mismatch'): hr['provider']='${aws.second}'
    if case=='same_alias':r['provider_config_key']='opaque!2'
    ev=compare_module_providers(h,p,s); out=correlate(l,b,ev);row=out['rows'][0]
    assert ('PROVIDER_EFFECTIVE_CONTEXT_UNVERIFIED' in row['reasons'])==(case=='same_alias')
    assert bool(out['reasons'])==(case!='default')
    assert (row['provider_partition'] is None)==(case=='mismatch')
    assert not out['session_admission_changed']
    import backend.iac.integrated_declaration_evidence as mod
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads)); calls=[]
    monkeypatch.setattr(mod,'compare_direct_sessions',lambda *a: calls.append(a) or {'status':'ENGINE_RESULT'})
    v=integrated_comparison(l,b,[entry('main.tf',json.dumps(h['.'][0]).encode())],json.dumps(p).encode(),s,session={})
    assert bool(calls)==(case=='default')
    assert v['direct_session']['status']==('ENGINE_RESULT' if case=='default' else 'NOT_COMPARABLE')


@pytest.mark.parametrize('docs,restricted',[
 ([{}],False),([{'provider':[{'aws':{}}]}],False),([{'provider':[{'"aws"':{'region':'"ap-northeast-2"','__is_block__':True}}]}],False),
 ([{'provider':[{'aws':{'alias':'secret_alias'}}]}],True),([{'provider':[{'aws':{'region':'${var.secret}'}}]}],True),([{'provider':[{'aws':{'profile':'secret-value'}}]}],True),([{'provider':[{'aws':{'region':True}}]}],True),([{'provider':[{'aws':{'assume_role':[{}]}}]}],True),([{'provider':[{'other':{}}]}],True),([{'provider':[{'aws':{}}]},{'provider':[{'aws':{}}]}],True),([{'provider':{}}],True),([{'provider':[{'aws':{},'"aws"':{}}]}],True),
 ([{'terraform':[{'required_providers':[{'aws':{'source':'"hashicorp/aws"','version':'~> 6.0'}}]}]}],False),([{'terraform':[{'required_providers':[{'aws':{'source':'"other/aws"'}}]}]}],True),([{'terraform':[{'required_providers':[{'aws':{'source':'"hashicorp/aws"','configuration_aliases':['${aws.other}']}}]}]}],True),([{'terraform':[{'required_providers':[{'other':{'source':'other/other'}}]}]}],True),([{'terraform':[{'required_providers':[{'aws':{'source':'hashicorp/aws'}},{'aws':{'source':'hashicorp/aws'}}]}]}],True)])
def test_hcl_root_provider_scope(docs,restricted,monkeypatch):
    docs=copy.deepcopy(docs);docs[0]['resource']=[{'aws_vpc':{'v':{'cidr_block':'192.0.2.0/24'}}}]
    before=copy.deepcopy(docs);issues=root_provider_scope_issues(docs);assert bool(issues)==restricted and before==docs
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));rs,_,snapshot=load_snapshot([entry(f'main{i}.tf',json.dumps(d).encode()) for i,d in enumerate(docs)])
    assert snapshot['analysis_restricted']==restricted and len(rs)==1
    assert all(x not in repr(snapshot) for x in ('secret_alias','secret-value','var.secret'))


@pytest.mark.parametrize('case,restricted',[
 ('default',False),('literal_region',False),('same_region',False),('different_region',True),('region_reference',True),('provider_profile',True),('provider_malformed',True),('provider_extra',True),('data_row',True),('data_change',True),('deposed_data_change',False)])
def test_plan_context_admission(case,restricted):
    p=fixture();provider=p['configuration']['provider_config']['aws'];region={'constant_value':'ap-northeast-2'}
    if case in ('literal_region','same_region','different_region'):provider['expressions']={'region':region}
    if case=='same_region':get(p,'aws_instance.a')['region']='ap-northeast-2'
    if case=='different_region':get(p,'aws_instance.a')['region']='us-east-1'
    if case=='region_reference':provider['expressions']={'region':{'references':['var.secret']}}
    if case=='provider_profile':provider['expressions']={'profile':{'constant_value':'secret-value'}}
    if case=='provider_malformed':provider['expressions']=[]
    if case=='provider_extra':provider['expressions']={'region':{'constant_value':'ap-northeast-2','references':['var.secret']}}
    if case=='data_row':p['planned_values']['root_module']['resources'].append({'mode':'data','address':'data.aws_vpc.private','values':{'id':'vpc-private'}})
    if case in ('data_change','deposed_data_change'):p['resource_changes'].append({'mode':'data','address':'data.aws_vpc.private','change':{'actions':['read']},**({'deposed':'old'} if case=='deposed_data_change' else {})})
    before=copy.deepcopy(p); rs,_,snap=load_plan(raw(p));assert before==p
    assert snap['analysis_restricted']==restricted,snap['warnings']
    assert not any(r.id.startswith('data.') for r in rs)
    assert all(v not in repr(snap) for v in ('secret-value','var.secret','vpc-private','data.aws_vpc.private'))
