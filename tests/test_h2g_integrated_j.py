"""Candidate: independently matched literal repeated Data Source evidence."""
import copy
import pytest
from test_h2g_integrated_i import fixture
from test_plan_session import app
from test_web_analysis import payload


def repeated_data(kind, depth, mode):
    d = fixture(depth=depth, data=kind)
    cfg=d['configuration']['root_module']; plan=d['planned_values']['root_module']
    while not any(r['mode']=='data' for r in plan['resources']):
        cfg=next(iter(cfg['module_calls'].values()))['module'];plan=plan['child_modules'][0]
    row=next(r for r in plan['resources'] if r['mode']=='data')
    old=row['address']; local=next(r['address'] for r in cfg['resources'] if r['mode']=='data')
    dec=next(r for r in cfg['resources'] if r['mode']=='data')
    change=next(r for r in d['resource_changes'] if r['address']==old)
    key=0 if mode=='count' else 'a'; suffix='[0]' if mode=='count' else '["a"]'
    dec['count_expression' if mode=='count' else 'for_each_expression']={'constant_value':1 if mode=='count' else {'a':True}}
    for r in (row,change):r.update(address=old+suffix,index=key)
    for r in cfg['resources']:
        for expr in r.get('expressions',{}).values():
            if local+'.id' in expr.get('references',[]):expr['references']=[local+suffix+'.id',local]
    return d,dec,row,change,cfg,local,suffix


@pytest.mark.parametrize('depth',[0,1,2])
@pytest.mark.parametrize('kind',['vpc','subnet','sg'])
@pytest.mark.parametrize('mode',['count','map'])
def test_repeated_data_exact(kind,depth,mode):
    d,*_=repeated_data(kind,depth,mode);before=copy.deepcopy(d);a=app(d)
    assert d==before
    assert not a.snapshot['analysis_restricted'],a.snapshot['warnings']
    assert a.snapshot['plan_context_evidence']['corroborated_data_sources']==1
    assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
    assert a.analyze(payload(a,destination_port=5432))['predicted_connectivity']=='BLOCKED'
    assert a.analyze(payload(a,source_port=49153))['predicted_connectivity']=='BLOCKED'


@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('fault',['missing_index','wrong_index','change_index','unindexed_ref','wrong_ref','unknown','sensitive','missing_change','extra_instance','wrong_count','both','pending','wrong_scope','bad_target'])
def test_repeated_data_restricted(mode,fault):
    d,dec,row,c,cfg,local,suffix=repeated_data('subnet',2,mode)
    if fault=='missing_index':row.pop('index')
    elif fault=='wrong_index':row['index']=False if mode=='count' else 'b'
    elif fault=='change_index':c['index']=False if mode=='count' else 'b'
    elif fault in ('unindexed_ref','wrong_ref'):
        for r in cfg['resources']:
            for expr in r.get('expressions',{}).values():
                if local+suffix+'.id' in expr.get('references',[]):expr['references']=[local+'.id' if fault=='unindexed_ref' else local+'["other"].id']
    elif fault=='unknown':c['change']['after_unknown']={'id':True}
    elif fault=='sensitive':row['sensitive_values']={'id':True}
    elif fault=='missing_change':d['resource_changes'].remove(c)
    elif fault=='extra_instance':d['resource_changes'].append(copy.deepcopy(c))
    elif fault=='wrong_count':dec['count_expression' if mode=='count' else 'for_each_expression']['constant_value']=2 if mode=='count' else {'a':True,'b':False}
    elif fault=='both':dec.update(count_expression={'constant_value':1},for_each_expression={'constant_value':{'a':0}})
    elif fault=='pending':c['change']['actions']=['read']
    elif fault=='wrong_scope':c['module_address']='module.other'
    elif fault=='bad_target':row['values']['id']='subnet-other';c['change']['after']['id']='subnet-other'
    assert app(d).snapshot['analysis_restricted']


@pytest.mark.parametrize('depth',[0,1,2])
@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('fault',[None,'swap','missing','mismatched_values'])
def test_two_data_instances_distinct_evidence(depth,mode,fault):
    d,dec,row,c,cfg,local,suffix=repeated_data('subnet',depth,mode)
    plan=d['planned_values']['root_module']
    while not any(r is row for r in plan['resources']):plan=plan['child_modules'][0]
    second=copy.deepcopy(row); second_change=copy.deepcopy(c)
    suffix2='[1]' if mode=='count' else '["b"]';key2=1 if mode=='count' else 'b'
    for x in (second,second_change):x.update(address=row['address'][:-len(suffix)]+suffix2,index=key2)
    subnet_plan=d['planned_values']['root_module']
    while not any(r['mode']=='managed' and r['type']=='aws_subnet' for r in subnet_plan['resources']):subnet_plan=subnet_plan['child_modules'][0]
    target=next(r['values'] for r in subnet_plan['resources'] if r['mode']=='managed' and r['type']=='aws_subnet' and r['name']=='b')
    for k in ('id','vpc_id','cidr_block'):second['values'][k]=target[k];second_change['change']['after'][k]=target[k]
    dec['count_expression' if mode=='count' else 'for_each_expression']['constant_value']=2 if mode=='count' else {'a':True,'b':False}
    plan['resources'].append(second);d['resource_changes'].append(second_change)
    consumer=next(r for r in cfg['resources'] if r['mode']=='managed' and r['type']=='aws_instance' and r['name']=='b')
    consumer.setdefault('expressions',{})['subnet_id']={'references':[local+suffix2+'.id',local]}
    if fault=='swap':consumer['expressions']['subnet_id']['references']=[local+suffix+'.id']
    elif fault=='missing':plan['resources'].remove(second)
    elif fault=='mismatched_values':second_change['change']['after']['cidr_block']='10.0.9.0/24'
    a=app(d)
    assert a.snapshot['analysis_restricted']==bool(fault),a.snapshot['warnings']
    if not fault:
        assert a.snapshot['plan_context_evidence']['corroborated_data_sources']==2
        assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE'
