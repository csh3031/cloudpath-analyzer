import copy
import pytest
from backend.iac.plan_adapter import load_plan, UNKNOWN
from backend.iac import plan_relationships
from test_plan_adapter import fixture, raw, row
from test_plan_session import fixture as direct, get, change, app
from test_web_analysis import payload


def evidence(d):
    rs,_,s=load_plan(raw(d))
    e=s['plan_relationship_evidence']
    return rs,s,e


def item(e,source,field):
    return next(x for x in e['rows'] if x['resource']==source and x['field']==field)


def config(d, address, field, refs):
    c=next(c for c in d['configuration']['root_module']['resources'] if c['address']==address)
    c.setdefault('expressions',{})[field]={'references':refs}
    return c


@pytest.mark.parametrize('refs,expected,unsupported', [
    (['aws_vpc.main.id'],'CANDIDATE_OVERLAP',False),
    (['var.secret','aws_vpc.main.id'],'CANDIDATE_OVERLAP',True),
    (['aws_subnet.b.id'],'NO_CANDIDATE_OVERLAP',False),
    (['module.net.id'],'NO_SUPPORTED_CANDIDATE',True),
    (['aws_vpc.missing.id'],'NO_SUPPORTED_CANDIDATE',True),
    (['aws_vpc.main'],'NO_SUPPORTED_CANDIDATE',True),
    (['${aws_vpc.main.id}'],'NO_SUPPORTED_CANDIDATE',True),
    ([], 'NO_SUPPORTED_CANDIDATE',False),
])
def test_comparison_does_not_change_gate(refs,expected,unsupported):
    d=direct();config(d,'aws_subnet.a','vpc_id',refs);old=copy.deepcopy(d)
    rs,s,e=evidence(d);x=item(e,'aws_subnet.a','vpc_id')
    assert x['comparison']==expected and x['unsupported_reference_present']==unsupported
    assert x['resolved_targets']==['aws_vpc.main'] and x['connectivity_status']=='NOT_EVALUATED'
    assert not s['analysis_restricted'] and app(d).analyze(payload(app(d)))['predicted_connectivity']=='REACHABLE'
    assert d==old and 'var.secret' not in repr(e)


def repeated():
    d=fixture(); root=d['planned_values']['root_module'];root['child_modules']=[]
    for key in ('dev','prod'):
        scope='module.net["'+key+'"].module.inner'; prefix=scope+'.'
        rows=[row('aws_subnet','a',{'id':'subnet-'+key,'vpc_id':'vpc-abc','cidr_block':'10.0.1.0/24'},prefix),row('aws_instance','a',{'id':'i-'+key,'subnet_id':'subnet-'+key},prefix)]
        outer=scope.rsplit('.module.',1)[0];root['child_modules'].append({'address':outer,'child_modules':[{'address':scope,'resources':rows}]})
        d['resource_changes']=[c for c in d['resource_changes'] if not c['address'].startswith(('module.network.','module.compute.'))]
        d['resource_changes'] += [dict(address=r['address'],mode='managed',change={'actions':['create'],'after_unknown':{},'after_sensitive':{}}) for r in rows]
    d['configuration']={'root_module':{'resources':[], 'module_calls':{'net':{'module':{'module_calls':{'inner':{'module':{'resources':[{'address':'aws_instance.a','mode':'managed','expressions':{'subnet_id':{'references':['aws_subnet.a.id']}}},{'address':'aws_subnet.a','mode':'managed'}]}}}}}}}}
    return d


@pytest.mark.parametrize('key',['dev','prod'])
def test_nested_repeated_scope(key):
    d=repeated();_,s,e=evidence(d);scope='module.net["'+key+'"].module.inner.'
    x=item(e,scope+'aws_instance.a','subnet_id'); assert x['candidate_targets']==x['resolved_targets']==[scope+'aws_subnet.a'];assert s['analysis_restricted']


@pytest.mark.parametrize('ref,targets,multiple',[('aws_subnet.a.id',['[0]','[1]'],True),('aws_subnet.a[1].id',['[1]'],False),('aws_subnet.a[2].id',[],False)])
def test_indexed_declaration(ref,targets,multiple):
    d=repeated();child=d['planned_values']['root_module']['child_modules'][0]['child_modules'][0];sub=child['resources'][0];old=sub['address'];sub['address']+='[0]';sub2=copy.deepcopy(sub);sub2['address']=old+'[1]';sub2['values']['id']='subnet-other';child['resources'].append(sub2)
    next(c for c in d['resource_changes'] if c['address']==old)['address']=sub['address'];d['resource_changes'].append(dict(address=sub2['address'],mode='managed',change={'actions':['create']}))
    decl=d['configuration']['root_module']['module_calls']['net']['module']['module_calls']['inner']['module']['resources'][0];decl['expressions']['subnet_id']['references']=[ref]
    _,_,e=evidence(d);x=item(e,child['address']+'.aws_instance.a','subnet_id'); assert x['candidate_targets']==[old+t for t in targets] and x['multiple_instances']==multiple


@pytest.mark.parametrize('mask',['after_unknown','after_sensitive'])
def test_mask_not_promoted(mask):
    d=direct();config(d,'aws_subnet.a','vpc_id',['aws_vpc.main.id']);change(d,'aws_subnet.a')[mask]={'vpc_id':True}
    rs,s,e=evidence(d);assert s['analysis_restricted'] and next(r for r in rs if r.id=='aws_subnet.a').attributes['vpc_id']==UNKNOWN
    if mask=='after_sensitive':
        assert not any(r['resource']=='aws_subnet.a' and r['field']=='vpc_id' for r in e['rows']);assert not s['expression_reference_hints']
    else:
        x=item(e,'aws_subnet.a','vpc_id');assert x['candidate_targets']==['aws_vpc.main'] and x['resolved_targets']==[] and x['comparison']=='NO_RESOLVED_ID'


def test_no_cross_scope_or_module_output_guess():
    d=repeated();decl=d['configuration']['root_module']['module_calls']['net']['module']['module_calls']['inner']['module']['resources'][0];decl['expressions']['subnet_id']['references']=['module.other.aws_subnet.a.id','aws_subnet.missing.id']
    _,_,e=evidence(d);x=item(e,'module.net["dev"].module.inner.aws_instance.a','subnet_id');assert not x['candidate_targets'] and x['unsupported_reference_present']


def test_duplicate_declarations_not_used():
    d=direct();c=config(d,'aws_subnet.a','vpc_id',['aws_vpc.main.id']);d['configuration']['root_module']['resources'].append(copy.deepcopy(c));_,s,e=evidence(d);assert e['detail_incomplete'] and not item(e,'aws_subnet.a','vpc_id')['candidate_targets'] and s['analysis_restricted'];assert not s['expression_reference_hints']


@pytest.mark.parametrize('refs',[None,{},[{},123,None]])
def test_malformed_references(refs):
    d=direct();config(d,'aws_subnet.a','vpc_id',refs);_,_,e=evidence(d);assert item(e,'aws_subnet.a','vpc_id')['unsupported_reference_present']


def test_non_allowlisted_fields_not_exported():
    d=direct();c=config(d,'aws_instance.a','user_data',['aws_vpc.main.id']);c['expressions']['secret_field']={'references':['aws_vpc.main.id'],'constant_value':'SECRET_X'};_,_,e=evidence(d);assert 'SECRET_X' not in repr(e) and 'user_data' not in repr(e) and 'secret_field' not in repr(e)


@pytest.mark.parametrize('limit',['MAX_WORK','MAX_ROWS','MAX_TARGETS'])
def test_budget(monkeypatch,limit):
    monkeypatch.setattr(plan_relationships,limit,1);_,s,e=evidence(direct());assert e['detail_incomplete'] and not s['analysis_restricted'];assert len(e['rows'])<=1


def test_missing_configuration_only_known_ids():
    d=fixture();rs,s,e=evidence(d);x=item(e,'module.compute.aws_instance.a','subnet_id');assert x['resolved_targets']==['module.network.aws_subnet.a'] and not x['candidate_targets'] and e['detail_incomplete']


def test_candidate_only_does_not_generate_address_envelope():
    d=direct();config(d,'aws_instance.a','subnet_id',['aws_subnet.a.id']);change(d,'aws_instance.a')['after_unknown']={'subnet_id':True,'private_ip':True}
    rs,s,e=evidence(d);x=item(e,'aws_instance.a','subnet_id');assert x['candidate_targets']==['aws_subnet.a'] and not x['resolved_targets'];assert s['analysis_restricted'] and not s['plan_address_constraints']
