"""One supplied AWS configuration, local Module remap, no live identity inference."""
import copy
import pytest
from test_module_session import project, setup, run


def configure(nested, root_alias, child_alias):
    d = project(nested)
    root = d['main.tf']
    root['provider'] = [{'aws': {'region':'"ap-northeast-2"', **({'alias':'"slot"'} if root_alias else {})}}]
    selection = '${aws.slot}' if root_alias else '${aws}'
    for b in root['resource']:
        for instances in b.values():
            for attrs in instances.values(): attrs['provider'] = selection
    for b in root['module']:
        for spec in b.values(): spec['providers'] = {'aws':selection, **({'aws.alt':selection} if child_alias else {})}
    leaf = d['leaf/main.tf'] if nested else d['node/main.tf']
    if child_alias:
        leaf['terraform'] = [{'required_providers':[{'aws':{'source':'"hashicorp/aws"','configuration_aliases':['${aws.alt}']}}]}]
        for b in leaf['resource']:
            for instances in b.values():
                for attrs in instances.values(): attrs['provider'] = '${aws.alt}'
        if nested:
            wrapper = d['node/main.tf']
            wrapper['terraform'] = copy.deepcopy(leaf['terraform'])
            wrapper['module'][0]['inner']['providers'] = {'aws':'${aws}', 'aws.alt':'${aws.alt}'}
    return d


@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('root_alias',[False,True])
@pytest.mark.parametrize('child_alias',[False,True])
@pytest.mark.parametrize('policy',['allow','sg','acl'])
def test_module_remap_session(nested,root_alias,child_alias,policy,monkeypatch):
    d=configure(nested,root_alias,child_alias)
    leaf=d['leaf/main.tf'] if nested else d['node/main.tf']
    if policy=='sg':d['main.tf']['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['from_port']=8443;d['main.tf']['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['to_port']=8443
    if policy=='acl':leaf['resource'][5]['aws_network_acl']['x']['ingress']=[]
    before=copy.deepcopy(d);r,i,s=setup(d,monkeypatch)
    assert d==before and not s['analysis_restricted'],s
    e=s['hcl_context_evidence'];assert e['status']=='DECLARED_STATIC_BINDING_MATCH' and e['account_region_identity']=='NOT_VERIFIED' and e['data_lookup']=='NOT_PERFORMED'
    assert 'slot' not in repr(e) and 'ap-northeast-2' not in repr(e)
    _,o=run(r,i,s);assert o['predicted_connectivity']==('REACHABLE' if policy=='allow' else 'BLOCKED'),o
    if policy=='allow':assert o['session_trace']['response']['status']=='PASS'


@pytest.mark.parametrize('fault',['missing_root_map','missing_alias_slot','unknown_parent','quoted_reference','extra_slot','wrong_child_provider','child_config','two_root_providers','region_expression','profile','unmodeled_requirement','data','remote','cycle','region_override','undeclared_alias','duplicate_requirement','nested_map_missing','nested_unknown_slot','sensitive','wrong_target'])
def test_module_remap_restricted(fault,monkeypatch):
    d=configure(True,True,True);root=d['main.tf'];wrapper=d['node/main.tf'];leaf=d['leaf/main.tf'];m=root['module'][0]['a'];p=root['provider'][0]['aws'];attrs=leaf['resource'][2]['aws_instance']['x']
    if fault=='missing_root_map':m.pop('providers')
    elif fault=='missing_alias_slot':m['providers'].pop('aws.alt')
    elif fault=='unknown_parent':m['providers']['aws']='${aws.other}'
    elif fault=='quoted_reference':m['providers']['aws']='"${aws.slot}"'
    elif fault=='extra_slot':m['providers']['aws.other']='${aws.slot}'
    elif fault=='wrong_child_provider':attrs['provider']='${aws.unknown}'
    elif fault=='child_config':leaf['provider']=[{'aws':{'region':'"ap-northeast-2"'}}]
    elif fault=='two_root_providers':root['provider'].append({'aws':{}})
    elif fault=='region_expression':p['region']='${var.region}'
    elif fault=='profile':p['profile']='secret'
    elif fault=='unmodeled_requirement':leaf['terraform'][0]['required_providers'][0]['aws']['source']='"other/aws"'
    elif fault=='data':leaf['data']=[{'aws_vpc':{'x':{}}}]
    elif fault=='remote':m['source']='git::https://example.invalid/x'
    elif fault=='cycle':wrapper['module'][0]['inner']['source']='../'
    elif fault=='region_override':attrs['region']='"us-east-1"'
    elif fault=='undeclared_alias':leaf['terraform'][0]['required_providers'][0]['aws'].pop('configuration_aliases')
    elif fault=='duplicate_requirement':leaf['terraform'].append(copy.deepcopy(leaf['terraform'][0]))
    elif fault=='nested_map_missing':wrapper['module'][0]['inner'].pop('providers')
    elif fault=='nested_unknown_slot':wrapper['module'][0]['inner']['providers']['aws.alt']='${aws.slot}'
    elif fault=='sensitive':leaf['variable'][2]['ip']['sensitive']=True
    elif fault=='wrong_target':attrs['subnet_id']='${aws_security_group.x.id}'
    before=copy.deepcopy(d);_,_,s=setup(d,monkeypatch);assert d==before and s['analysis_restricted'],(fault,s)

@pytest.mark.parametrize('serialization',['traversal_key','quoted_key','bare_default'])
def test_provider_map_parser_shapes(serialization,monkeypatch):
    d=configure(True,False,True)
    for b in d['main.tf']['module']:
        spec=next(iter(b.values()));mapping=spec['providers']
        if serialization=='traversal_key':spec['providers']={'${'+k+'}':v for k,v in mapping.items()}
        elif serialization=='quoted_key':spec['providers']={'"'+k+'"':v for k,v in mapping.items()}
        else:spec['providers']={k:'aws' for k in mapping}
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']=='REACHABLE'

@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('mode',['count','map'])
def test_remap_repeated_module(nested,mode,monkeypatch):
    d=configure(nested,True,False)
    root=d['main.tf'];m=root['module'][1]['b']
    m.update(**({'count':1} if mode=='count' else {'for_each':{'node':True}}))
    receive=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    receive['security_group_id']='${module.b'+('[0]' if mode=='count' else '["node"]')+'.sg}'
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']=='REACHABLE' and o['session_trace']['response']['status']=='PASS'
