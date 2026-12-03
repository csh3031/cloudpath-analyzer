"""Bounded comparison of supplied prefix list declarations only."""
import copy
import json
import pytest
from backend.iac.cross_input_audit import compare_snapshots, HCL, PLAN
from backend.iac.plan_adapter import load_plan
from test_cross_input_audit import snap
from test_iac_common_model import r
from test_plan_adapter import row, raw

A='aws_ec2_managed_prefix_list.a'
E='aws_ec2_managed_prefix_list_entry.a'
SAME='SAME_DECLARED_PREFIX_LIST'; DIFF='DIFFERENT_DECLARED_PREFIX_LIST'; NO='NOT_COMPARABLE'

def parent(**kw):
    return r(A, **dict({'address_family':'IPv4','max_entries':4}, **kw))

def entry(**kw):
    return r(E, **dict({'prefix_list_id':'${'+A+'.id}','cidr':'192.0.2.0/24'}, **kw))

def inline(*cidrs, **kw):
    return parent(entry=[{'cidr':c} for c in cidrs],**kw)

def check(a,b,masks=None):
    if masks is None: masks={}
    if any(x.id==A and 'entry' not in x.attributes for x in b):
        masks=copy.deepcopy(masks);masks.setdefault(A,{}).setdefault('entry','NOT_PROVIDED')
    left,right=snap(a,HCL),snap(b,PLAN,masks)
    before=copy.deepcopy((left,right));result=compare_snapshots(left,right)
    assert (left,right)==before and result['connectivity']=='NOT_EVALUATED' and result['effective_policy_equivalence']=='NOT_EVALUATED'
    assert '192.0.2.' not in json.dumps(result)
    return next(x['status'] for x in result['prefix_list_declarations'] if x['address']==A)

@pytest.mark.parametrize('mode,expected', [('same',SAME),('different',DIFF),('capacity',DIFF),('missing',NO),('mixed',NO),('owner',NO),('duplicate',NO),('host_bits',NO),('wrong_family',NO),('empty',SAME),('omitted',NO),('reverse',SAME),('reordered',SAME),('capacity_exceeded',NO),('boolean_capacity',NO),('bad_cidr',NO),('symbolic',NO),('ipv6',SAME),('different_family',DIFF),('missing_parent',NO),('extra_field',NO)])
def test_comparison(mode,expected):
    a=[inline('192.0.2.0/24')];b=[parent(),entry()]
    if mode=='different':b=[parent(),entry(cidr='198.51.100.0/24')]
    if mode=='capacity':b=[parent(max_entries=3),entry()]
    if mode in ('missing','omitted'):b=[parent()]
    if mode=='mixed':b=[inline('192.0.2.0/24'),entry()]
    if mode=='owner':b=[parent(),entry(prefix_list_id='pl-external')]
    if mode=='duplicate':b=[inline('192.0.2.0/24','192.0.2.0/24')]
    if mode=='host_bits':b=[parent(),entry(cidr='192.0.2.1/24')]
    if mode=='wrong_family':b=[parent(),entry(cidr='2001:db8::/32')]
    if mode=='empty':a=b=[inline()]
    if mode=='reverse':a,b=b,a
    if mode=='reordered':a=[inline('192.0.2.0/24','198.51.100.0/24')];b=[inline('198.51.100.0/24','192.0.2.0/24')]
    if mode=='capacity_exceeded':b=[inline('192.0.2.0/24','198.51.100.0/24',max_entries=1)]
    if mode=='boolean_capacity':b=[parent(max_entries=True),entry()]
    if mode=='bad_cidr':b=[parent(),entry(cidr='192.0.2.0')]
    if mode=='symbolic':b=[parent(),entry(cidr='${var.cidr}')]
    if mode=='ipv6':a=[inline('2001:0db8::/32',address_family='IPv6')];b=[parent(address_family='IPv6'),entry(cidr='2001:db8::/32')]
    if mode=='different_family':b=[parent(address_family='IPv6'),entry(cidr='2001:db8::/32')]
    if mode=='missing_parent':b=[entry()]
    if mode=='extra_field':b=[parent(entry=[{'cidr':'192.0.2.0/24','unknown_field':1}])]
    assert check(a,b)==expected

@pytest.mark.parametrize('address,field', [(A,'address_family'),(A,'max_entries'),(A,'entry'),(E,'prefix_list_id'),(E,'cidr')])
@pytest.mark.parametrize('state',['SENSITIVE','UNKNOWN_AFTER_APPLY'])
def test_mask(address,field,state):
    b=[inline('192.0.2.0/24')] if field=='entry' else [parent(),entry()]
    assert check([inline('192.0.2.0/24')],b,{address:{field:state}})==NO

@pytest.mark.parametrize('mode,expected',[('inline',SAME),('standalone',SAME),('masked',NO),('unknown',NO),('mixed',NO),('missing_metadata',NO),('external',NO),('duplicate_id',NO)])
def test_plan_adapter(mode,expected):
    attrs={'id':'pl-demo','address_family':'IPv4','max_entries':4}
    if mode in ('inline','masked','mixed','unknown'):attrs['entry']=[{'cidr':'192.0.2.0/24','description':'private-description'}]
    rows=[row('aws_ec2_managed_prefix_list','a',attrs)]
    if mode in ('standalone','mixed','external','duplicate_id','missing_metadata'):
        rows.append(row('aws_ec2_managed_prefix_list_entry','a',{'id':'entry-demo','prefix_list_id':'pl-other' if mode=='external' else 'pl-demo','cidr':'192.0.2.0/24','description':'private-description'}))
    if mode=='duplicate_id':rows.append(row('aws_ec2_managed_prefix_list','b',dict(attrs)))
    changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{},'after_sensitive':{}}) for x in rows]
    if mode=='masked':changes[0]['change']['after_sensitive']={'entry':[{'cidr':True}]}
    if mode=='unknown':changes[0]['change']['after_unknown']={'entry':True}
    if mode=='missing_metadata':changes[1]['change'].pop('after_sensitive')
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=changes)
    p=load_plan(raw(d)); h=snap([inline('192.0.2.0/24')],HCL); result=compare_snapshots(h,p)
    assert p[2]['analysis_restricted'] and result['connectivity']=='NOT_EVALUATED'
    assert next(x['status'] for x in result['prefix_list_declarations'] if x['address']==A)==expected
    for secret in ('pl-demo','entry-demo','private-description','192.0.2.'):
        assert secret not in json.dumps(result)


def test_parser_shaped_loader(monkeypatch):
    from test_upload_snapshot import _h2c_snapshot
    doc={'resource':[{'aws_ec2_managed_prefix_list':{'a':inline('192.0.2.0/24').attributes}}]}
    h=_h2c_snapshot(doc,monkeypatch)
    p=snap([parent(),entry()],PLAN,{A:{'entry':'NOT_PROVIDED'}})
    assert compare_snapshots(h,p)['prefix_list_declarations']==[{'address':A,'field':'prefix_list_entries','status':SAME}]


def test_exact_repeated_owner():
    a='module.net[0].aws_ec2_managed_prefix_list.a["x"]'
    b='module.net[1].aws_ec2_managed_prefix_list.a["x"]'
    h=snap([r(a,**inline('192.0.2.0/24').attributes),r(b,**inline('198.51.100.0/24').attributes)],HCL)
    p=snap([r(a,**parent().attributes),r(b,**parent().attributes),r('module.net[0].aws_ec2_managed_prefix_list_entry.a',cidr='192.0.2.0/24',prefix_list_id='${'+a+'.id}'),r('module.net[1].aws_ec2_managed_prefix_list_entry.a',cidr='192.0.2.0/24',prefix_list_id='${'+b+'.id}')],PLAN,{a:{'entry':'NOT_PROVIDED'},b:{'entry':'NOT_PROVIDED'}})
    assert {x['address']:x['status'] for x in compare_snapshots(h,p)['prefix_list_declarations']}=={a:SAME,b:DIFF}
