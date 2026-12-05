"""Synthetic nested/repeated Plan admission and static request/response tests."""
import copy
import pytest
from backend.iac.plan_adapter import load_plan
from test_h2g_integrated_e import complete_fixture
from test_h2g_integrated_f import explicit_context, add_data, standalone, standalone_acl, setv, sync
from test_h2g_integrated_g import repeat
from test_plan_adapter import raw
from test_plan_session import app, get, change
from test_web_analysis import payload

AWS='registry.terraform.io/hashicorp/aws'


def nest(d, select, name='net', parent=None, source='./net'):
    cfg=d['configuration']['root_module'] if parent is None else parent[0]
    plan=d['planned_values']['root_module'] if parent is None else parent[1]
    prefix=(plan.get('address','')+'.' if parent else '')+'module.'+name
    chosen=[r for r in plan['resources'] if select(r)]
    addresses={r['address'] for r in chosen}
    # Choose declarations using local instance base, preserving resource repetition.
    local={r['address'].removeprefix(plan.get('address','')+'.' if parent else '').split('[')[0] for r in chosen}
    decl=[x for x in cfg['resources'] if x['address'] in local]
    cfg['resources']=[x for x in cfg['resources'] if x['address'] not in local]
    plan['resources']=[r for r in plan['resources'] if r['address'] not in addresses]
    child={'resources':decl}; values={'address':prefix,'resources':chosen}
    cfg.setdefault('module_calls',{})[name]={'source':source,'module':child}
    plan.setdefault('child_modules',[]).append(values)
    for r in chosen:
        old=r['address'];local_addr=old.removeprefix(plan.get('address','')+'.' if parent else '')
        r['address']=prefix+'.'+local_addr
        c=next(x for x in d['resource_changes'] if x['address']==old)
        c.update(address=r['address'],module_address=prefix)
    return child,values


def fixture(style='inline', depth=1, indexed=False, data=None, alias=True):
    d=complete_fixture()
    if style=='legacy':standalone(d,'legacy')
    if style=='modern':standalone(d,'modern');standalone_acl(d,True)
    explicit_context(d,alias)
    if data=='vpc':add_data(d,'aws_vpc','aws_vpc.main','aws_subnet.a','vpc_id')
    if data=='subnet':add_data(d,'aws_subnet','aws_subnet.a','aws_instance.a','subnet_id')
    if data=='sg':add_data(d,'aws_security_group','aws_security_group.a','aws_instance.a','vpc_security_group_ids')
    if indexed:repeat(d,'count',('aws_security_group','aws_instance'))
    cfg=d['configuration']['root_module'];rows=d['planned_values']['root_module']['resources']
    for decl in cfg['resources']:
        a=decl['address']; typ,name=a.removeprefix('data.').split('.')
        decl.update(type=typ,name=name)
    for r in rows:
        c=next(x for x in d['resource_changes'] if x['address']==r['address'])
        c.update(type=r['type'],name=r['name'],provider_name=r['provider_name'])
    if depth:
        n=nest(d,lambda r:r['type']!='aws_vpc' or r['mode']=='data')
        if depth==2:nest(d,lambda r:r['type']=='aws_instance' or (r['mode']=='data' and r['type']!='aws_vpc'),name='compute',parent=n,source='../compute')
    return d


@pytest.mark.parametrize('depth',[1,2])
@pytest.mark.parametrize('style',['inline','legacy','modern'])
@pytest.mark.parametrize('alias',[False,True])
def test_nested_actual_path(depth,style,alias):
    d=fixture(style,depth,alias=alias);original=copy.deepcopy(d);a=app(d)
    assert not a.snapshot['analysis_restricted'],a.snapshot['warnings']
    assert a.snapshot['plan_session_scope']=='DIRECT_KNOWN_IPV4_EXPLICIT_MODULES'
    assert a.snapshot['plan_module_evidence']['module_instances']==depth
    assert a.snapshot['plan_module_evidence']['status']=='SUPPLIED_STATIC_MODULE_INSTANCE_SET_MATCH'
    assert a.snapshot['plan_context_evidence']['account_region_identity']=='NOT_VERIFIED'
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
    assert a.analyze(payload(a,destination_port=5432))['predicted_connectivity']=='BLOCKED'
    assert a.analyze(payload(a,source_port=49153))['predicted_connectivity']=='BLOCKED'
    assert a.analyze(payload(a))['session_trace']['response']['status']=='PASS'
    assert d==original


@pytest.mark.parametrize('kind',['vpc','subnet','sg'])
@pytest.mark.parametrize('depth',[1,2])
def test_scoped_data(kind,depth):
    d=fixture(depth=depth,data=kind);a=app(d)
    assert not a.snapshot['analysis_restricted'],a.snapshot['warnings']
    assert a.snapshot['plan_context_evidence']['corroborated_data_sources']==1
    assert a.snapshot['plan_module_evidence']['data_instances']==1
    assert all('.data.' not in r.id for r in a.resources)
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
    assert a.analyze(payload(a,source_port=49153))['predicted_connectivity']=='BLOCKED'


@pytest.mark.parametrize('depth',[1,2])
def test_repeated_resources_inside_module(depth):
    a=app(fixture(depth=depth,indexed=True))
    assert not a.snapshot['analysis_restricted'],a.snapshot['warnings']
    assert sum('[' in r.id for r in a.resources)==4
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'


def repeated_module(mode,style='inline'):
    # Two instances of one module declaration, each containing one endpoint.
    d=fixture(style=style,depth=0)
    cfg=d['configuration']['root_module'];plan=d['planned_values']['root_module']
    chosen=[r for r in plan['resources'] if r['type']=='aws_instance']
    plan['resources']=[r for r in plan['resources'] if r not in chosen]
    cfg['resources']=[r for r in cfg['resources'] if r['type']!='aws_instance']
    expr={'count_expression':{'constant_value':2}} if mode=='count' else {'for_each_expression':{'constant_value':{'a':1,'b':2}}}
    cfg['module_calls']={'compute':{'source':'./compute','module':{'resources':[dict(address='aws_instance.x',mode='managed',type='aws_instance',name='x',provider_config_key='aws')]},**expr}}
    plan['child_modules']=[]
    for i,r in enumerate(chosen):
        old=r['address'];suffix=f'[{i}]' if mode=='count' else f'["{"ab"[i]}"]';m='module.compute'+suffix
        r.update(address=m+'.aws_instance.x',name='x')
        c=next(x for x in d['resource_changes'] if x['address']==old);c.update(address=r['address'],name='x',module_address=m)
        plan['child_modules'].append({'address':m,'resources':[r]})
    return d


@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('style',['inline','legacy','modern'])
def test_repeated_module(mode,style):
    d=repeated_module(mode,style);a=app(d)
    assert not a.snapshot['analysis_restricted'],a.snapshot['warnings']
    assert a.snapshot['plan_module_evidence']['module_instances']==2
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
    assert a.analyze(payload(a,destination_port=5432))['predicted_connectivity']=='BLOCKED'


@pytest.mark.parametrize('fault',['no_source','remote','escape','cycle','bad_path','version','missing_decl','duplicate_decl','wrong_decl','wrong_binding','extra_provider','no_region','wrong_region','missing_scope','duplicate_scope','wrong_scope','wrong_change_scope','missing_change','extra_change','deposed','missing_mask','missing_after','unknown','sensitive','wrong_after','wrong_metadata','module_count_unknown','module_count_zero','module_count_wrong','module_count_bool','module_both','extra_decl','data_wrong_scope','data_external','data_pending','data_mask','data_missing_ref','data_wrong_binding','data_repeat','data_duplicate','data_unknown_region'])
def test_nested_restricted(fault):
    d=fixture(depth=2,data='subnet');cfg=d['configuration']['root_module'];call=cfg['module_calls']['net'];child=call['module'];inner=child['module_calls']['compute'];plan=d['planned_values']['root_module'];n=plan['child_modules'][0];m=n['child_modules'][0];row=next(x for x in m['resources'] if x['mode']=='managed');c=next(x for x in d['resource_changes'] if x['address']==row['address']);decl=next(x for x in inner['module']['resources'] if x['mode']=='managed');data=next(x for x in m['resources'] if x['mode']=='data');dc=next(x for x in d['resource_changes'] if x['address']==data['address']);dd=next(x for x in inner['module']['resources'] if x['mode']=='data');consumer=next(x for x in inner['module']['resources'] if x['address']=='aws_instance.a')
    if fault=='no_source':call.pop('source')
    elif fault=='remote':call['source']='example/foo/aws'
    elif fault=='escape':call['source']='../outside'
    elif fault=='cycle':inner['source']='../net'
    elif fault=='bad_path':call['source']='./net//x'
    elif fault=='version':call['version']='1.2'
    elif fault=='missing_decl':inner['module']['resources'].remove(decl)
    elif fault=='duplicate_decl':inner['module']['resources'].append(copy.deepcopy(decl))
    elif fault=='wrong_decl':decl['type']='aws_subnet'
    elif fault=='wrong_binding':decl['provider_config_key']='wrong'
    elif fault=='extra_provider':d['configuration']['provider_config']['other']={'full_name':AWS}
    elif fault=='no_region':d['configuration']['provider_config']['aws'].pop('expressions')
    elif fault=='wrong_region':row['values']['region']='us-east-1';c['change']['after']['region']='us-east-1'
    elif fault=='missing_scope':n['child_modules']=[]
    elif fault=='duplicate_scope':# invalid Plan tree is rejected by outer adapter
        n['child_modules'].append(copy.deepcopy(m))
    elif fault=='wrong_scope':row['module_address']='module.other'
    elif fault=='wrong_change_scope':c['module_address']='module.other'
    elif fault=='missing_change':d['resource_changes'].remove(c)
    elif fault=='extra_change':d['resource_changes'].append(dict(c,address='aws_instance.deleted',change={'actions':['delete']}))
    elif fault=='deposed':d['resource_changes'].append(dict(c,deposed='old'))
    elif fault=='missing_mask':c['change'].pop('after_unknown')
    elif fault=='missing_after':c['change'].pop('after')
    elif fault=='unknown':c['change']['after_unknown']={'subnet_id':True}
    elif fault=='sensitive':c['change']['after_sensitive']={'private_ip':True}
    elif fault=='wrong_after':c['change']['after']['subnet_id']='subnet-b'
    elif fault=='wrong_metadata':c['type']='aws_subnet'
    elif fault=='module_count_unknown':inner['count_expression']={'references':['var.n']}
    elif fault=='module_count_zero':inner['count_expression']={'constant_value':0}
    elif fault=='module_count_wrong':inner['count_expression']={'constant_value':2}
    elif fault=='module_count_bool':inner['count_expression']={'constant_value':True}
    elif fault=='module_both':inner.update(count_expression={'constant_value':1},for_each_expression={'constant_value':{'a':1}})
    elif fault=='extra_decl':inner['module']['resources'].append(dict(decl,address='aws_instance.extra',name='extra'))
    elif fault=='data_wrong_scope':consumer['expressions']['subnet_id']['references']=['module.other.data.aws_subnet.private_data.id']
    elif fault=='data_external':data['values']['id']='external-subnet';dc['change']['after']['id']='external-subnet'
    elif fault=='data_pending':dc['change']['actions']=['read']
    elif fault=='data_mask':dc['change']['after_unknown']={'id':True}
    elif fault=='data_missing_ref':consumer.pop('expressions')
    elif fault=='data_wrong_binding':dd['provider_config_key']='other'
    elif fault=='data_repeat':dd['count_expression']={'constant_value':1}
    elif fault=='data_duplicate':m['resources'].append(copy.deepcopy(data))
    elif fault=='data_unknown_region':dc['change']['after_unknown']={'region':True}
    else:raise AssertionError(fault)
    before=copy.deepcopy(d)
    if fault=='duplicate_scope':
        with pytest.raises(ValueError,match='duplicate planned module'):load_plan(raw(d))
    else:
        s=load_plan(raw(d))[2];assert s['analysis_restricted'],(fault,s['warnings'])
    assert d==before


@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('fault',['key_missing','change_index','count_mismatch','invalid_key','extra_empty_scope'])
def test_repeated_module_fault(mode,fault):
    d=repeated_module(mode);root=d['planned_values']['root_module'];c=d['configuration']['root_module']['module_calls']['compute'];row=root['child_modules'][0]['resources'][0]
    if fault=='key_missing':root['child_modules'].pop()
    elif fault=='change_index':next(x for x in d['resource_changes'] if x['address']==row['address'])['index']=0
    elif fault=='count_mismatch':c['count_expression' if mode=='count' else 'for_each_expression']['constant_value']=1 if mode=='count' else {'a':1}
    elif fault=='invalid_key':c['count_expression' if mode=='count' else 'for_each_expression']['constant_value']=-1 if mode=='count' else {'x.y':1}
    elif fault=='extra_empty_scope':root['child_modules'].append({'address':'module.compute_unused','resources':[]})
    assert load_plan(raw(d))[2]['analysis_restricted']


@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('kind',['aws_subnet','aws_security_group'])
def test_repeated_module_data_correspondence(mode,kind):
    d=repeated_module(mode);call=d['configuration']['root_module']['module_calls']['compute'];decl=call['module']['resources'][0]
    field='subnet_id' if kind=='aws_subnet' else 'vpc_security_group_ids'
    decl['expressions']={field:{'references':[f'data.{kind}.lookup.id']}}
    call['module']['resources'].append(dict(address=f'data.{kind}.lookup',type=kind,name='lookup',mode='data',provider_config_key='aws'))
    for i,m in enumerate(d['planned_values']['root_module']['child_modules']):
        target='a' if i==0 else 'b';attrs=get(d,kind+'.'+target)
        fields=('id','vpc_id','cidr_block','region') if kind=='aws_subnet' else ('id','vpc_id','region')
        v={k:attrs[k] for k in fields};a=m['address']+f'.data.{kind}.lookup';r=dict(address=a,type=kind,name='lookup',mode='data',provider_name=AWS,values=v,sensitive_values={})
        m['resources'].append(r);d['resource_changes'].append(dict(address=a,mode='data',name='lookup',type=kind,provider_name=AWS,module_address=m['address'],change=dict(actions=['no-op'],after=copy.deepcopy(v),after_unknown={},after_sensitive={})))
    before=copy.deepcopy(d);a=app(d);assert not a.snapshot['analysis_restricted'],a.snapshot['warnings']
    assert a.snapshot['plan_context_evidence']['corroborated_data_sources']==2
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
    assert a.analyze(payload(a,source_port=49153))['predicted_connectivity']=='BLOCKED'
    assert d==before
    # Cross-instance identity substitution is not a scope-local corroboration.
    modules=d['planned_values']['root_module']['child_modules'];r1,r2=[m['resources'][1] for m in modules]
    r1['values']=copy.deepcopy(r2['values']);c=next(x for x in d['resource_changes'] if x['address']==r1['address']);c['change']['after']=copy.deepcopy(r1['values'])
    assert load_plan(raw(d))[2]['analysis_restricted']


@pytest.mark.parametrize('mode',['count','map'])
def test_repeat_root_and_nested_resources(mode):
    d=fixture(depth=0);repeat(d,mode,('aws_subnet','aws_instance','aws_security_group','aws_network_acl','aws_route_table_association'))
    n=nest(d,lambda r:r['type'] in ('aws_instance','aws_security_group'))
    nest(d,lambda r:r['type']=='aws_instance',name='compute',parent=n,source='../compute')
    a=app(d);assert not a.snapshot['analysis_restricted'],a.snapshot['warnings']
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'


def test_conflicting_local_source_declarations():
    d=fixture(depth=0);nest(d,lambda r:r['type']=='aws_instance',name='compute',source='./common');nest(d,lambda r:r['type']=='aws_subnet',name='network',source='./common')
    s=load_plan(raw(d))[2];assert s['analysis_restricted'] and any('local Module source declaration' in x for x in s['warnings'])
