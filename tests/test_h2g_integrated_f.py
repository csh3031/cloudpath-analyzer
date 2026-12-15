"""Integrated explicit Plan policies, scoped evidence and strict comparison."""
import copy
import json
import pytest
from backend.iac.plan_adapter import load_plan, UNKNOWN
from test_plan_session import get, change, app
from test_plan_adapter import raw, row
from test_web_analysis import payload
from test_h2g_integrated_e import complete_fixture


def add(d,typ,name,values):
    r=row(typ,name,values);a=r['address']
    d['planned_values']['root_module']['resources'].append(r)
    d['resource_changes'].append(dict(address=a,mode='managed',type=typ,name=name,provider_name=r['provider_name'],change=dict(actions=['no-op'],after_unknown={},after_sensitive={},after=copy.deepcopy(values))))
    d['configuration']['root_module']['resources'].append(dict(address=a,mode='managed',provider_config_key='aws'))
    return a


def sync(d,a):change(d,a)['after']=copy.deepcopy(get(d,a))


def setv(d,a,k,v):get(d,a)[k]=v;sync(d,a)


def snapshot(d):return load_plan(raw(d))[2]


def standalone(d,style):
    for side in ('a','b'):
        sg='aws_security_group.'+side
        for direction in ('ingress','egress'):
            rules=get(d,sg).pop(direction)
            for i,r in enumerate(rules):
                if style=='legacy':values=dict(security_group_id='sg-'+side,type=direction,**r);typ='aws_security_group_rule'
                else:
                    values=dict(security_group_id='sg-'+side,ip_protocol=r['protocol'],from_port=r['from_port'],to_port=r['to_port'],cidr_ipv4=r['cidr_blocks'][0]);typ='aws_vpc_security_group_'+direction+'_rule'
                add(d,typ,f'{side}_{direction}_{i}',values)
        sync(d,sg)
    return d


def standalone_acl(d,association=False):
    for side in ('a','b'):
        acl='aws_network_acl.'+side
        for direction in ('ingress','egress'):
            for i,r in enumerate(get(d,acl).pop(direction)):
                values=dict(r);values['rule_number']=values.pop('rule_no');values['rule_action']=values.pop('action');values.update(network_acl_id='acl-'+side,egress=direction=='egress')
                add(d,'aws_network_acl_rule',f'{side}_{direction}_{i}',values)
        if association:
            get(d,acl).pop('subnet_ids');add(d,'aws_network_acl_association',side,dict(network_acl_id='acl-'+side,subnet_id='subnet-'+side))
        sync(d,acl)
    return d

@pytest.mark.parametrize('style',['legacy','modern','acl','acl_assoc','legacy_acl','modern_acl_assoc','inline_sg_ref','inline_self'])
def test_explicit_profile_path(style):
    d=complete_fixture()
    if style.startswith(('legacy','modern')): standalone(d,style.split('_')[0])
    if 'acl' in style:standalone_acl(d,'assoc' in style)
    if style=='inline_sg_ref':
        for side,other in [('a','b'),('b','a')]:
            for direction in ('ingress','egress'):
                r=get(d,'aws_security_group.'+side)[direction][0];r.pop('cidr_blocks');r['security_groups']=['sg-'+other]
            sync(d,'aws_security_group.'+side)
    if style=='inline_self':
        setv(d,'aws_instance.b','vpc_security_group_ids',['sg-a']);
        for direction in ('ingress','egress'):
            r=get(d,'aws_security_group.a')[direction][0];r.pop('cidr_blocks');r['self']=True
        sync(d,'aws_security_group.a')
    before=copy.deepcopy(d);a=app(d);assert d==before
    assert a.snapshot['analysis_restricted'] is False,a.snapshot['warnings']
    assert a.snapshot['plan_session_scope']=='DIRECT_KNOWN_IPV4_EXPLICIT_POLICIES'
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
    assert a.analyze(payload(a,destination_port=5432))['predicted_connectivity']=='BLOCKED'
    assert a.analyze(payload(a,source_port=49153))['predicted_connectivity']=='BLOCKED'

@pytest.mark.parametrize('fault',['missing_after','unknown','sensitive','wrong_owner','mixed','missing_dir','unmodeled','contradictory','dual_peer','wrong_peer','invalid_protocol','missing_mask'])
def test_standalone_sg_fail_closed(fault):
    d=standalone(complete_fixture(),'modern');a='aws_vpc_security_group_ingress_rule.b_ingress_0';v=get(d,a)
    if fault=='missing_after':change(d,a).pop('after')
    elif fault=='unknown':change(d,a)['after_unknown']={'cidr_ipv4':True}
    elif fault=='sensitive':change(d,a)['after_sensitive']={'cidr_ipv4':True}
    elif fault=='wrong_owner':setv(d,a,'security_group_id','subnet-a')
    elif fault=='mixed':setv(d,'aws_security_group.b','ingress',[])
    elif fault=='missing_dir':
        d['planned_values']['root_module']['resources']=[x for x in d['planned_values']['root_module']['resources'] if x['address']!=a]
        d['resource_changes']=[x for x in d['resource_changes'] if x['address']!=a]
        d['configuration']['root_module']['resources']=[x for x in d['configuration']['root_module']['resources'] if x['address']!=a]
    elif fault=='unmodeled':setv(d,a,'other_policy_field','private-value')
    elif fault=='contradictory':change(d,a)['after']['from_port']=777
    elif fault=='dual_peer':setv(d,a,'referenced_security_group_id','sg-a')
    elif fault=='wrong_peer':v.pop('cidr_ipv4');v['referenced_security_group_id']='subnet-a';sync(d,a)
    elif fault=='invalid_protocol':setv(d,a,'ip_protocol','icmp')
    else:change(d,a).pop('after_unknown')
    s=snapshot(d);assert s['analysis_restricted'],(fault,s['warnings']);assert 'private-value' not in repr(s)

@pytest.mark.parametrize('fault',['mixed','duplicate','bad_direction','bad_action','bad_owner','missing_port','mixed_assoc','unmodeled'])
def test_standalone_acl_fail_closed(fault):
    d=standalone_acl(complete_fixture(),True);a='aws_network_acl_rule.a_egress_0'
    if fault=='mixed':setv(d,'aws_network_acl.a','egress',[])
    elif fault=='duplicate':setv(d,'aws_network_acl_rule.a_egress_1','rule_number',100)
    elif fault=='bad_direction':setv(d,a,'egress',1)
    elif fault=='bad_action':setv(d,a,'rule_action','permit')
    elif fault=='bad_owner':setv(d,a,'network_acl_id','sg-a')
    elif fault=='missing_port':get(d,a).pop('from_port');sync(d,a)
    elif fault=='mixed_assoc':setv(d,'aws_network_acl.a','subnet_ids',['subnet-a'])
    else:setv(d,a,'extra_policy','private-value')
    assert snapshot(d)['analysis_restricted']

@pytest.mark.parametrize('case',['sg_rules','sg_peers','acl_rules','sg_membership','acl_membership','rule_desc_conflict','rule_multiplicity','bad_type','rule_order_bad_shape'])
def test_after_order_semantics(case):
    d=complete_fixture();a='aws_security_group.a';field='egress'
    if case=='sg_rules':
        get(d,a)[field].append(dict(get(d,a)[field][0],from_port=1));sync(d,a)
        change(d,a)['after'][field].reverse()
    elif case=='sg_peers':
        get(d,a)[field][0]['cidr_blocks'].append('10.0.3.0/24');sync(d,a);change(d,a)['after'][field][0]['cidr_blocks'].reverse()
    elif case=='acl_rules':
        a='aws_network_acl.a';change(d,a)['after'][field].reverse()
    elif case=='sg_membership':
        a='aws_instance.a';field='vpc_security_group_ids';setv(d,a,field,['sg-a','sg-b']);change(d,a)['after'][field].reverse()
    elif case=='acl_membership':
        # Association duplication can independently restrict session; compare field availability only.
        a='aws_network_acl.a';field='subnet_ids';setv(d,a,field,['subnet-a','subnet-b']);change(d,a)['after'][field].reverse()
    elif case=='rule_desc_conflict':change(d,a)['after'][field][0]['description']='private-description'
    elif case=='rule_multiplicity':change(d,a)['after'][field].append(copy.deepcopy(get(d,a)[field][0]))
    elif case=='bad_type':change(d,a)['after'][field][0]['from_port']=False
    else:change(d,a)['after'][field]=[json.dumps(get(d,a)[field][0],sort_keys=True)]
    rs,_,s=load_plan(raw(d));value=next(r for r in rs if r.id==a).attributes[field]
    assert (value!=UNKNOWN)==(case in ('sg_rules','sg_peers','acl_rules','sg_membership','acl_membership'))
    if value==UNKNOWN:assert s['analysis_restricted']

@pytest.mark.parametrize('field,value',[('region','us-east-1'),('secondary_private_ips',['10.0.1.50']),('network_interface',[{'network_interface_id':'eni-hidden'}]),('ipv6_cidr_blocks',['2001:db8::/64'])])
def test_explicit_guarded_context_conflicts(field,value):
    d=complete_fixture();change(d,'aws_instance.a')['after'][field]=value
    s=snapshot(d);assert s['analysis_restricted'];assert 'Contradictory planned region/address/interface evidence' in s['warnings']
    assert 'eni-hidden' not in repr(s)

@pytest.mark.parametrize('field,value',[('type','aws_subnet'),('name','other'),('provider_name','registry.terraform.io/example/other')])
def test_change_metadata_conflict(field,value):
    d=complete_fixture();c=next(x for x in d['resource_changes'] if x['address']=='aws_instance.a');c[field]=value
    rs,_,s=load_plan(raw(d));assert s['analysis_restricted'];assert 'Contradictory planned resource metadata' in s['warnings'];assert next(r for r in rs if r.id=='aws_instance.a').attributes['private_ip']==UNKNOWN


def test_conflicting_after_id_quarantines_both_sides():
    d=complete_fixture();change(d,'aws_security_group.a')['after']['id']='sg-b';rs,_,s=load_plan(raw(d));idx={r.id:r for r in rs}
    assert idx['aws_instance.a'].attributes['vpc_security_group_ids']==[UNKNOWN] and idx['aws_instance.b'].attributes['vpc_security_group_ids']==[UNKNOWN]
    assert s['analysis_restricted']


def explicit_context(d,alias=False):
    p=d['configuration']['provider_config']['aws'];p['expressions']={'region':{'constant_value':'ap-northeast-2'}}
    if alias:p['alias']='private-alias'
    for r in d['planned_values']['root_module']['resources']:
        r['values']['region']='ap-northeast-2';sync(d,r['address'])
    return d


def add_data(d,typ,target,source,field):
    names={'aws_vpc':('id','cidr_block'),'aws_subnet':('id','vpc_id','cidr_block'),'aws_security_group':('id','vpc_id')}
    values={k:get(d,target)[k] for k in names[typ]};values['region']='ap-northeast-2'
    address='data.'+typ+'.private_data';r=row(typ,'private_data',values);r.update(address=address,mode='data')
    d['planned_values']['root_module']['resources'].append(r)
    c=dict(address=address,mode='data',type=typ,name=r['name'],provider_name=r['provider_name'],change=dict(actions=['no-op'],after=copy.deepcopy(values),after_unknown={},after_sensitive={}))
    d['resource_changes'].append(c)
    cfg=d['configuration']['root_module']['resources'];decl=dict(address=address,mode='data',type=typ,name=r['name'],provider_config_key='aws');cfg.append(decl)
    consumer=next(x for x in cfg if x['address']==source);consumer.setdefault('expressions',{})[field]={'references':[address,address+'.id']}
    return r,c,decl,consumer

@pytest.mark.parametrize('alias,data_kind',[(True,None),(False,'vpc'),(True,'subnet'),(True,'sg'),(True,'all')])
def test_explicit_context_session(alias,data_kind):
    d=explicit_context(complete_fixture(),alias)
    if data_kind in ('vpc','all'):add_data(d,'aws_vpc','aws_vpc.main','aws_subnet.a','vpc_id')
    if data_kind in ('subnet','all'):add_data(d,'aws_subnet','aws_subnet.a','aws_instance.a','subnet_id')
    if data_kind in ('sg','all'):add_data(d,'aws_security_group','aws_security_group.a','aws_instance.a','vpc_security_group_ids')
    before=copy.deepcopy(d);a=app(d);s=a.snapshot;assert d==before
    assert s['analysis_restricted'] is False,s['warnings']
    assert s['plan_session_scope']=='DIRECT_KNOWN_IPV4_EXPLICIT_CONTEXT'
    e=s['plan_context_evidence'];assert e['status']=='SUPPLIED_STATIC_CONTEXT_MATCH' and e['corroborated_data_sources']==(0 if data_kind is None else 3 if data_kind=='all' else 1)
    assert e['data_lookup']=='NOT_PERFORMED' and e['account_region_identity']=='NOT_VERIFIED' and not e['live_observation']
    assert not any(r.id.startswith('data.') for r in a.resources)
    assert all(x not in repr(s) for x in ('private-alias','private_data','vpc-demo','sg-a','subnet-a'))
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
    assert a.analyze(payload(a,source_port=49153))['predicted_connectivity']=='BLOCKED'

@pytest.mark.parametrize('fault',['alias_missing_region','alias_bad','region_missing','region_conflict','managed_binding','data_region','data_pending','data_mask','data_schema_shape','data_missing_after','data_after_disagree','data_external','data_field_conflict','data_duplicate','data_no_decl','data_wrong_binding','data_no_ref','data_ref_wrong_type','data_missing_change','data_deposed','data_bad_type','data_extra_provider','data_count','data_unsupported'])
def test_explicit_context_restricted(fault):
    d=explicit_context(complete_fixture(),True);p=d['configuration']['provider_config']['aws']
    r,c,decl,consumer=add_data(d,'aws_subnet','aws_subnet.a','aws_instance.a','subnet_id');v=r['values'];after=c['change']['after']
    if fault=='alias_missing_region':p.pop('expressions')
    elif fault=='alias_bad':p['alias']={'private-value':1}
    elif fault=='region_missing':get(d,'aws_instance.a').pop('region');sync(d,'aws_instance.a')
    elif fault=='region_conflict':change(d,'aws_instance.a')['after']['region']='us-east-1'
    elif fault=='managed_binding':consumer['provider_config_key']='other'
    elif fault=='data_region':v['region']=after['region']='us-east-1'
    elif fault=='data_pending':c['change']['actions']=['read']
    elif fault=='data_mask':c['change']['after_sensitive']={'id':True}
    elif fault=='data_schema_shape':r['sensitive_values']={'id':[]}
    elif fault=='data_missing_after':c['change'].pop('after')
    elif fault=='data_after_disagree':after['id']='subnet-private-value'
    elif fault=='data_external':v['id']=after['id']='subnet-private-value'
    elif fault=='data_field_conflict':v['cidr_block']=after['cidr_block']='10.0.99.0/24'
    elif fault=='data_duplicate':d['resource_changes'].append(copy.deepcopy(c))
    elif fault=='data_no_decl':d['configuration']['root_module']['resources'].remove(decl)
    elif fault=='data_wrong_binding':decl['provider_config_key']='other'
    elif fault=='data_no_ref':consumer['expressions']={}
    elif fault=='data_ref_wrong_type':consumer['expressions']={'vpc_security_group_ids':{'references':[r['address']+'.id']}}
    elif fault=='data_missing_change':d['resource_changes'].remove(c)
    elif fault=='data_deposed':c['deposed']='private-value'
    elif fault=='data_bad_type':r['type']='aws_vpc'
    elif fault=='data_extra_provider':d['configuration']['provider_config']['other']=dict(p)
    elif fault=='data_count':decl['count_expression']={'constant_value':1}
    else:r['address']='data.aws_other.private_data'
    s=snapshot(d);assert s['analysis_restricted'],(fault,s['warnings']);assert s['plan_session_scope']=='TOPOLOGY_ONLY'
    assert 'private-value' not in repr(s) and 'private_data' not in repr(s)


def test_context_and_standalone_policies_combined():
    d=explicit_context(standalone_acl(standalone(complete_fixture(),'modern'),True),True)
    add_data(d,'aws_security_group','aws_security_group.a','aws_instance.a','vpc_security_group_ids')
    a=app(d);assert not a.snapshot['analysis_restricted'],a.snapshot['warnings']
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
    assert a.analyze(payload(a,destination_port=5432))['predicted_connectivity']=='BLOCKED'

@pytest.mark.parametrize('style',['standalone','alias','data'])
@pytest.mark.parametrize('bad_mask',['container_list','scalar_nested','list_mismatch','nested_unknown','unmodeled_mask'])
def test_strict_new_profile_mask_shape(style,bad_mask):
    d=complete_fixture()
    if style=='standalone':standalone(d,'modern')
    else:explicit_context(d,True)
    if style=='data':add_data(d,'aws_subnet','aws_subnet.a','aws_instance.a','subnet_id')
    target=next(r for r in d['planned_values']['root_module']['resources'] if r['address']=='aws_instance.a');c=change(d,target['address'])
    if bad_mask=='container_list':target['sensitive_values']=[]
    elif bad_mask=='scalar_nested':c['after_unknown']={'private_ip':[]}
    elif bad_mask=='list_mismatch':c['after_unknown']={'vpc_security_group_ids':[]}
    elif bad_mask=='nested_unknown':c['after_unknown']={'vpc_security_group_ids':[True]}
    else:
        # A true mask for a non-projected standalone policy field must not be dropped.
        if style!='standalone':standalone(d,'modern')
        if style!='standalone':
            for r in d['planned_values']['root_module']['resources']:
                if r['mode']=='managed':r['values']['region']='ap-northeast-2';sync(d,r['address'])
        change(d,'aws_vpc_security_group_ingress_rule.a_ingress_0')['after_unknown']={'unmodeled_policy':True}
    assert snapshot(d)['analysis_restricted']

@pytest.mark.parametrize('style',['standalone','alias'])
@pytest.mark.parametrize('fault',['context_mask','cfg_type','cfg_name'])
def test_new_profile_guarded_context_and_declaration_identity(style,fault):
    d=standalone(complete_fixture(),'modern') if style=='standalone' else explicit_context(complete_fixture(),True)
    a='aws_instance.a';cfg=next(x for x in d['configuration']['root_module']['resources'] if x['address']==a)
    if fault=='context_mask':change(d,a)['after_unknown']={'secondary_private_ips':[]}
    elif fault=='cfg_type':cfg['type']='aws_vpc'
    else:cfg['name']='b'
    assert snapshot(d)['analysis_restricted']
