"""Synthetic integration: exact repeated Plan and explicit root HCL binding."""
import copy
import pytest
from backend.iac.plan_adapter import load_plan
from backend.iac.explicit_hcl_context import project_single_root_alias
from test_h2g_integrated_e import complete_fixture
from test_h2g_integrated_f import standalone, standalone_acl, explicit_context, add_data
from test_plan_adapter import raw
from test_plan_session import app
from test_web_analysis import payload
from test_upload_snapshot import _indexed_doc, _h2c_snapshot
from scripts.serve_cloudpath import AnalysisApp


def repeat(d, mode, kinds=('aws_instance','aws_subnet','aws_security_group','aws_network_acl','aws_route_table_association')):
    root=d['configuration']['root_module']; cfg=root['resources']; rows=d['planned_values']['root_module']['resources']
    for typ in kinds:
        base=typ+'.x'; keys=[0,1] if mode=='count' else ['a','b']
        old=[typ+'.a',typ+'.b']; declarations=[x for x in cfg if x['address'] in old]
        assert len(declarations)==2
        cfg[:]=[x for x in cfg if x['address'] not in old]
        cfg.append(dict(address=base,mode='managed',type=typ,name='x',provider_config_key='aws',**({'count_expression':{'constant_value':2}} if mode=='count' else {'for_each_expression':{'constant_value':{'a':0,'b':1}}})))
        for old_address,key in zip(old,keys):
            suffix=f'[{key}]' if mode=='count' else f'["{key}"]'
            r=next(x for x in rows if x['address']==old_address); c=next(x for x in d['resource_changes'] if x['address']==old_address)
            r.update(address=base+suffix,index=key,name='x');c.update(address=base+suffix,index=key,name='x',type=typ,provider_name=r['provider_name'])
    return d

@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('style',['inline','legacy','modern_acl','alias','data'])
def test_repeated_plan_actual_session(mode,style):
    d=complete_fixture()
    if style=='legacy': standalone(d,'legacy')
    if style=='modern_acl': standalone(d,'modern');standalone_acl(d,True)
    if style in ('alias','data'): explicit_context(d,True)
    if style=='data': add_data(d,'aws_vpc','aws_vpc.main','aws_subnet.a','vpc_id')
    # The declaration-level reference hints must remain common to the repeated
    # instances; choose a nonrepeated consumer for this fixture.
    kinds=('aws_instance','aws_security_group','aws_network_acl','aws_route_table_association') if style=='data' else ('aws_instance','aws_subnet','aws_security_group','aws_network_acl','aws_route_table_association')
    d=repeat(d,mode,kinds); before=copy.deepcopy(d)
    a=app(d); assert d==before and not a.snapshot['analysis_restricted'],a.snapshot['warnings']
    assert a.snapshot['plan_session_scope']=='DIRECT_KNOWN_IPV4_EXPLICIT_REPETITION'
    assert a.snapshot['plan_repetition_evidence']['status']=='SUPPLIED_STATIC_INSTANCE_SET_MATCH'
    for kw,want in [({},'REACHABLE'),({'destination_port':5432},'BLOCKED'),({'source_port':49153},'BLOCKED')]:
        result=a.analyze(payload(a,**kw));assert result['predicted_connectivity']==want
        if want=='REACHABLE':assert result['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('fault',['unknown_expr','wrong_count','bool_count','negative_count','oversize','both','missing_index','wrong_index','bool_index','wrong_change_index','missing_after','missing_mask','sensitive','contradictory','wrong_binding','wrong_decl_type','extra_decl','indexed_decl','no_decl','bad_key','tuple_map','map_mismatch','unindexed_extra','module_calls','duplicate_declaration','unknown_native'])
def test_repeated_fail_closed(fault):
    mode='map' if fault in ('bad_key','tuple_map','map_mismatch') else 'count'
    d=repeat(complete_fixture(),mode);cfg=d['configuration']['root_module']['resources'];decl=next(x for x in cfg if x['address']=='aws_instance.x');row=next(x for x in d['planned_values']['root_module']['resources'] if x['address'].startswith('aws_instance.x['));change=next(x for x in d['resource_changes'] if x['address']==row['address']);c=change['change']
    if fault=='unknown_expr':decl['count_expression']={'references':['var.n']}
    elif fault=='wrong_count':decl['count_expression']['constant_value']=1
    elif fault=='bool_count':decl['count_expression']['constant_value']=True
    elif fault=='negative_count':decl['count_expression']['constant_value']=-1
    elif fault=='oversize':decl['count_expression']['constant_value']=301
    elif fault=='both':decl['for_each_expression']={'constant_value':{}}
    elif fault=='missing_index':row.pop('index')
    elif fault=='wrong_index':row['index']=1
    elif fault=='bool_index':row['index']=False
    elif fault=='wrong_change_index':change['index']=1
    elif fault=='missing_after':c.pop('after')
    elif fault=='missing_mask':c.pop('after_unknown')
    elif fault=='sensitive':c['after_sensitive']={'private_ip':True}
    elif fault=='contradictory':c['after']['private_ip']='10.0.1.99'
    elif fault=='wrong_binding':decl['provider_config_key']='other'
    elif fault=='wrong_decl_type':decl['type']='aws_subnet'
    elif fault=='extra_decl':cfg.append(dict(address='aws_instance.extra',mode='managed',provider_config_key='aws'))
    elif fault=='indexed_decl':decl['address']=row['address']
    elif fault=='no_decl':cfg.remove(decl)
    elif fault=='bad_key':decl['for_each_expression']['constant_value']={'a.b':0,'b':1}
    elif fault=='tuple_map':decl['for_each_expression']['constant_value']=['a','b']
    elif fault=='map_mismatch':decl['for_each_expression']['constant_value']={'a':0,'c':1}
    elif fault=='unindexed_extra':next(x for x in d['resource_changes'] if x['address']=='aws_vpc.main')['index']=0
    elif fault=='module_calls':d['configuration']['root_module']['module_calls']={'unused':{}}
    elif fault=='duplicate_declaration':cfg.append(copy.deepcopy(decl))
    elif fault=='unknown_native':c['after_unknown']={'subnet_id':True}
    before=copy.deepcopy(d);_,_,s=load_plan(raw(d));assert d==before and s['analysis_restricted'],(fault,s)


def alias_doc(mode='count'):
    d=_indexed_doc(mode);d['provider']=[{'aws':{'alias':'"private_slot"','region':'"ap-northeast-2"'}}]
    for block in d['resource']:
        for instances in block.values():
            for attrs in instances.values():attrs['provider']='${aws.private_slot}'
    return d

@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('block',['none','sg','acl'])
def test_hcl_root_alias_session(mode,block,monkeypatch):
    d=alias_doc(mode)
    if block=='sg':d['resource'][3]['aws_security_group']['x']['egress']=[]
    if block=='acl':d['resource'][6]['aws_network_acl']['x']['ingress']=[]
    rs,i,s=_h2c_snapshot(d,monkeypatch);assert not s['analysis_restricted'],s['warnings']
    assert s['hcl_context_evidence']['status']=='DECLARED_STATIC_BINDING_MATCH'
    assert 'private_slot' not in repr(s) and s['hcl_context_evidence']['account_region_identity']=='NOT_VERIFIED'
    a=AnalysisApp(rs,i,s);o=a.analyze(payload(a));assert o['predicted_connectivity']==('REACHABLE' if block=='none' else 'BLOCKED')
    if block=='none':assert o['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('fault',['missing_selection','other_alias','quoted_ref','literal_ref','missing_region','unknown_region','profile','two_providers','wrong_source','data','module','region_override','lifecycle','sensitive_ref','wrong_target','no_endpoints','alias_expression','bad_alias'])
def test_hcl_alias_fail_closed(fault,monkeypatch):
    d=alias_doc();p=d['provider'][0]['aws'];a=d['resource'][0]['aws_vpc']['a'];inst=d['resource'][2]['aws_instance']['x']
    if fault=='missing_selection':a.pop('provider')
    elif fault=='other_alias':a['provider']='${aws.other}'
    elif fault=='quoted_ref':a['provider']='"${aws.private_slot}"'
    elif fault=='literal_ref':a['provider']='aws.private_slot'
    elif fault=='missing_region':p.pop('region')
    elif fault=='unknown_region':p['region']='${var.region}'
    elif fault=='profile':p['profile']='private-value'
    elif fault=='two_providers':d['provider'].append({'aws':{}})
    elif fault=='wrong_source':d['terraform']=[{'required_providers':[{'aws':{'source':'other/aws'}}]}]
    elif fault=='data':d['data']=[{'aws_vpc':{'v':{}}}]
    elif fault=='module':d['module']=[{'x':{'source':'./x'}}]
    elif fault=='region_override':a['region']='us-east-1'
    elif fault=='lifecycle':a['lifecycle']=[{}]
    elif fault=='sensitive_ref':d['variable']=[{'private':{'sensitive':True,'default':'10.0.1.10'}}];inst['private_ip']='${var.private}'
    elif fault=='wrong_target':inst['subnet_id']='${aws_security_group.x[count.index].id}'
    elif fault=='no_endpoints':d['resource'].pop(2)
    elif fault=='alias_expression':p['alias']='${var.name}'
    elif fault=='bad_alias':p['alias']='bad.alias'
    before=copy.deepcopy(d);_,_,s=_h2c_snapshot(d,monkeypatch);assert d==before and s['analysis_restricted'],(fault,s)

@pytest.mark.parametrize('mode',['count','map'])
def test_alias_projection_nonmutating(mode):
    d=alias_doc(mode);before=copy.deepcopy(d);out,e=project_single_root_alias([d]);assert d==before and out!=[d] and e['resource_declarations']==8

@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('decl_kind',['supported','unsupported'])
def test_inactive_template_not_assumed_valid(mode,decl_kind):
    d=repeat(complete_fixture(),mode);cfg=d['configuration']['root_module']['resources']
    typ='aws_instance' if decl_kind=='supported' else 'aws_unknown'
    cfg.append(dict(address=typ+'.unused',mode='managed',provider_config_key='aws',**({'count_expression':{'constant_value':0}} if mode=='count' else {'for_each_expression':{'constant_value':{}}})))
    assert load_plan(raw(d))[2]['analysis_restricted']

@pytest.mark.parametrize('mode',['count','map'])
def test_repeated_standalone_acl_association(mode):
    d=standalone_acl(complete_fixture(),True)
    d=repeat(d,mode,('aws_instance','aws_subnet','aws_security_group','aws_network_acl','aws_network_acl_association','aws_route_table_association'))
    a=app(d); assert not a.snapshot['analysis_restricted'],a.snapshot
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
    assert a.analyze(payload(a,source_port=49153))['predicted_connectivity']=='BLOCKED'

@pytest.mark.parametrize('case',['direct','extra_vpc'])
def test_unindexed_alias_root(case,monkeypatch):
    from backend.iac.terraform_parser import resolve_root_documents
    docs,_=resolve_root_documents([_indexed_doc()],expand_repetitions=True)
    d=docs[0];d.pop('locals',None)
    # Replace exact indexed names/references with distinct ordinary names.
    import json
    d=json.loads(json.dumps(d).replace('[0]','_a').replace('[1]','_b'))
    d['provider']=[{'aws':{'alias':'"private_slot"','region':'"ap-northeast-2"'}}]
    for block in d['resource']:
        for instances in block.values():
            for attrs in instances.values():attrs['provider']='${aws.private_slot}'
    if case=='extra_vpc':d['resource'].append({'aws_vpc':{'other':{'cidr_block':'192.0.2.0/24','provider':'${aws.private_slot}'}}})
    rs,i,s=_h2c_snapshot(d,monkeypatch)
    assert s['analysis_restricted']==(case=='extra_vpc'),s
    if case=='direct':
        a=AnalysisApp(rs,i,s);assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
