"""Transient data evidence bridge; parser-shaped input, not Provider execution."""
import base64,copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.upload_snapshot import load_snapshot
from backend.iac.plan_adapter import load_plan
from backend.iac.integrated_declaration_evidence import integrated_comparison
from backend.iac.explicit_plan_context import DATA_FIELDS,AWS
from test_h2g_integrated_i import fixture
from test_h2g_integrated_j import repeated_data
from test_h2g_session_projection import request_data


def inputs(kind='subnet',mode='single',alias=True,selector='ref'):
    d=fixture(depth=0,data=kind,alias=alias) if mode=='single' else repeated_data(kind,0,mode)[0]
    if not alias:d['configuration']['provider_config']['aws'].pop('alias',None)
    rs=d['planned_values']['root_module']['resources'];ds=next(x for x in rs if x['mode']=='data');a=ds['address'];typ=ds['type'];name=ds['name'];ident=ds['values']['id']
    cfg=d['configuration']['root_module']['resources'];decl=next(x for x in cfg if x['mode']=='data');target=next(x['address'] for x in rs if x['mode']=='managed' and x['values']['id']==ident)
    ids={x['values']['id']:'${'+x['address']+'.id}' for x in rs if x['mode']=='managed'}
    def sym(v):
        if type(v) is dict:return {k:sym(x) for k,x in v.items()}
        if type(v) is list:return [sym(x) for x in v]
        return ids.get(v,v) if type(v) is str else v
    h={'terraform':[{'required_providers':[{'aws':{'source':'"hashicorp/aws"'}}]}], 'provider':[{'aws':{'region':'"ap-northeast-2"'}}], 'resource':[],'data':[]}
    if alias:h['provider'][0]['aws']['alias']='"private-alias"'
    schema={'format_version':'1.0','provider_schemas':{AWS:{'resource_schemas':{},'data_source_schemas':{}}}}
    def spec(table,t,fields):
        attrs=schema['provider_schemas'][AWS][table].setdefault(t,{'version':0,'block':{'attributes':{}}})['block']['attributes']
        attrs.update({f:{'optional':True} for f in fields})
    for r in rs:
        if r['mode']!='managed':continue
        attrs=sym({k:v for k,v in r['values'].items() if k not in ('id','region')})
        if r['type']=='aws_route_table':attrs.pop('route',None)
        c=next(x for x in cfg if x['address']==r['address']);c['schema_version']=0;c.setdefault('expressions',{})
        for f,e in c['expressions'].items():
            if a+'.id' in e.get('references',[]):
                attrs[f]=['${'+a+'.id}'] if type(attrs[f]) is list else '${'+a+'.id}'
        spec('resource_schemas',r['type'],set(attrs)|set(c['expressions']))
        if alias:attrs['provider']='${aws.private-alias}'
        h['resource'].append({r['type']:{r['name']:attrs}})
    body={'id':'${'+target+'.id}' if selector=='ref' else '"'+ident+'"'}
    decl['schema_version']=0;decl['expressions']={'id':{'references':[target+'.id',target]} if selector=='ref' else {'constant_value':ident}}
    if mode=='count':body['count']=1
    if mode=='map':body['for_each']={'a':True}
    if alias:body['provider']='${aws.private-alias}'
    h['data'].append({typ:{name:body}});spec('data_source_schemas',typ,DATA_FIELDS[typ]);return h,d,schema,body,ds,decl


def entry(h):return {'name':'main.tf','content_base64':base64.b64encode(json.dumps(h).encode()).decode()}


def compare(monkeypatch,h,d,schema,session=True):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    entries=[entry(h)];raw=json.dumps(d).encode();hs=load_snapshot(entries);ps=load_plan(raw)
    original=copy.deepcopy((hs,ps,h,d,schema))
    result=integrated_comparison(hs,ps,entries,raw,schema,session=request_data() if session else None)
    assert (hs,ps,h,d,schema)==original
    assert hs[2]['analysis_restricted'] and result['hcl_restricted']
    out=result['supplied_hcl_data_projection'];assert not out['session_admission_changed'] and not out['live_observation']
    return out,result


@pytest.mark.parametrize('kind',['vpc','subnet','sg'])
@pytest.mark.parametrize('mode',['single','count','map'])
@pytest.mark.parametrize('alias',[True,False])
@pytest.mark.parametrize('selector',['ref','literal'])
def test_root_data_projection(monkeypatch,kind,mode,alias,selector):
    h,d,s,*_=inputs(kind,mode,alias,selector);out,result=compare(monkeypatch,h,d,s)
    assert out['status']=='SUPPLIED_STATIC_RELATIONS_MATCH', (out,result['provider_declarations'])
    assert out['corroborated_data_instances']==out['corroborated_consumer_fields']==1
    assert out['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT',out['direct_session']
    assert out['direct_session']['hcl']['prediction']=='REACHABLE'
    assert result['direct_session']['status']=='NOT_COMPARABLE'


@pytest.mark.parametrize('fault',['selector','region','other_alias','missing_selector','unknown','sensitive','schema_sensitive','schema_missing','wrong_dependency','wrong_consumer','extra_filter','non_id','unused','nested','count_mismatch','local_reference','extra_data','source_mismatch','bad_provider','wrong_type','zero','unindexed'])
def test_root_data_restricted(monkeypatch,fault):
    mode='count' if fault in ('count_mismatch','zero','unindexed') else 'single'
    h,d,s,body,row,decl=inputs(mode=mode)
    inst=next(x['aws_instance']['a'] for x in h['resource'] if 'aws_instance' in x and 'a' in x['aws_instance'])
    c=next(x for x in d['resource_changes'] if x['address']==row['address'])['change']
    if fault=='selector':body['id']='${aws_subnet.b.id}'
    elif fault=='region':h['provider'][0]['aws']['region']='"us-east-1"'
    elif fault=='other_alias':body['provider']='${aws.other}'
    elif fault=='missing_selector':body.pop('id')
    elif fault=='unknown':c['after_unknown']={'id':True}
    elif fault=='sensitive':c['after_sensitive']={'id':True}
    elif fault=='schema_sensitive':s['provider_schemas'][AWS]['data_source_schemas']['aws_subnet']['block']['attributes']['id']['sensitive']=True
    elif fault=='schema_missing':s['provider_schemas'][AWS]['data_source_schemas'].clear()
    elif fault=='wrong_dependency':decl['expressions']['id']={'references':['aws_subnet.b.id']}
    elif fault=='wrong_consumer':inst['subnet_id']='${data.aws_subnet.private_data.vpc_id}'
    elif fault=='extra_filter':body['filter']=[{'name':'x','values':['y']}]
    elif fault=='non_id':inst['subnet_id']='${data.aws_subnet.private_data.cidr_block}'
    elif fault=='unused':inst['subnet_id']='${aws_subnet.a.id}'
    elif fault=='nested':h['module']=[{'x':{'source':'./child'}}]
    elif fault=='count_mismatch':body['count']=2
    elif fault=='local_reference':h['locals']=[{'hidden':'${data.aws_subnet.private_data.id}'}]
    elif fault=='extra_data':h['data'].append({'aws_vpc':{'unmatched':{'id':'${aws_vpc.main.id}'}}})
    elif fault=='source_mismatch':h['terraform'][0]['required_providers'][0]['aws']['source']='"example/aws"'
    elif fault=='bad_provider':h['provider'][0]['aws']['profile']='"private-value"'
    elif fault=='wrong_type':inst['vpc_security_group_ids']=['${data.aws_subnet.private_data.id}']
    elif fault=='zero':body['count']=0
    elif fault=='unindexed':inst['subnet_id']='${data.aws_subnet.private_data.id}'
    out,_=compare(monkeypatch,h,d,s);assert out['status']=='RESTRICTED' and 'comparison' not in out and 'direct_session' not in out
    assert 'private-value' not in repr(out) and 'private-alias' not in repr(out)

@pytest.mark.parametrize('fault',[None,'swap','extra','bad_ref','sensitive','wrong_key','duplicate_key','unknown_value','wrong_consumer'])
def test_distinct_map_selectors(monkeypatch,fault):
    h,d,s,body,r,decl=inputs(mode='map');base=decl['address'];old=r['address'];second=copy.deepcopy(r);second.update(address=base+'["b"]',index='b')
    from test_plan_session import get
    for key in DATA_FIELDS['aws_subnet']:second['values'][key]=get(d,'aws_subnet.b')[key]
    c=copy.deepcopy(next(x for x in d['resource_changes'] if x['address']==old));c.update(address=second['address'],index='b');c['change']['after']=copy.deepcopy(second['values'])
    d['planned_values']['root_module']['resources'].append(second);d['resource_changes'].append(c)
    decl['for_each_expression']={'constant_value':{'a':'subnet-a','b':'subnet-b'}};decl['expressions']={'id':{'references':['each.value']}}
    body['for_each']={'"a"':'"subnet-a"','"b"':'"subnet-b"'};body['id']='${each.value}'
    cfg=next(x for x in d['configuration']['root_module']['resources'] if x['address']=='aws_instance.b');cfg['expressions']['subnet_id']={'references':[second['address']+'.id',base]}
    inst=next(x['aws_instance']['b'] for x in h['resource'] if 'aws_instance' in x and 'b' in x['aws_instance']);inst['subnet_id']='${'+second['address']+'.id}'
    if fault=='swap':body['for_each']={'a':'subnet-b','b':'subnet-a'};decl['for_each_expression']['constant_value']={'a':'subnet-b','b':'subnet-a'}
    elif fault=='extra':body['for_each']['c']='subnet-a'
    elif fault=='bad_ref':decl['expressions']['id']={'references':['var.other']}
    elif fault=='sensitive':c['change']['after_sensitive']={'id':True}
    elif fault=='wrong_key':body['for_each']['c']=body['for_each'].pop('"b"')
    elif fault=='duplicate_key':body['for_each']['a']='subnet-a'
    elif fault=='unknown_value':body['for_each']['"b"']='${var.secret}'
    elif fault=='wrong_consumer':inst['subnet_id']='${'+old+'.id}'
    out,_=compare(monkeypatch,h,d,s)
    assert out['status']==('RESTRICTED' if fault else 'SUPPLIED_STATIC_RELATIONS_MATCH'),out
    if not fault:assert out['corroborated_data_instances']==out['corroborated_consumer_fields']==2 and out['direct_session']['hcl']['prediction']=='REACHABLE'


@pytest.mark.parametrize('kind',['vpc','subnet','sg'])
@pytest.mark.parametrize('fault',[None,'auto_vars','explicit_vars'])
def test_zip_selected_root(monkeypatch,kind,fault):
    import io,zipfile
    h,d,s,*_=inputs(kind);buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        z.writestr('net/main.tf',json.dumps(h));z.writestr('other/main.tf','{}')
        if fault=='auto_vars':z.writestr('net/terraform.tfvars','{}')
        if fault=='explicit_vars':z.writestr('net/explicit.tfvars','{}')
    entries=[{'name':'project.zip','content_base64':base64.b64encode(buf.getvalue()).decode()}]
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));opts={'root':'net'}
    if fault=='explicit_vars':opts['tfvars']='net/explicit.tfvars'
    raw=json.dumps(d).encode();hs=load_snapshot(entries,**opts);ps=load_plan(raw)
    before=copy.deepcopy((hs,ps,entries));out=integrated_comparison(hs,ps,entries,raw,s,**opts,session=request_data())['supplied_hcl_data_projection']
    assert (hs,ps,entries)==before and hs[2]['analysis_restricted']
    assert out['status']==('RESTRICTED' if fault else 'SUPPLIED_STATIC_RELATIONS_MATCH'),out
    if not fault:assert out['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT'


@pytest.mark.parametrize('kw,want',[({'destination_port':5432},'BLOCKED'),({'source_port':49153},'BLOCKED'),({'complete_config':False},'UNKNOWN')])
def test_conditional_request_response(monkeypatch,kw,want):
    h,d,s,*_=inputs();entries=[entry(h)];raw=json.dumps(d).encode();monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    hs=load_snapshot(entries);ps=load_plan(raw)
    out=integrated_comparison(hs,ps,entries,raw,s,session=request_data(**kw))['supplied_hcl_data_projection']
    assert out['status']=='SUPPLIED_STATIC_RELATIONS_MATCH' and out['direct_session']['hcl']['prediction']==out['direct_session']['plan']['prediction']==want


def test_web_transient_comparison(monkeypatch):
    from backend.iac.declaration_comparison_web import compare_declaration_upload
    h,d,s,*_=inputs();monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    def file(n,x):return {'name':n,'content_base64':base64.b64encode(json.dumps(x).encode()).decode()}
    body={'input_identity':'current','hcl_files':[entry(h)],'plan_file':file('plan.json',d),'schema_file':file('schema.json',s)};original=copy.deepcopy(body)
    result=compare_declaration_upload(body,'current');assert body==original and not result['session_admission_changed'] and result['inventory_registration']=='NOT_PERFORMED'
    out=result['comparison']['supplied_hcl_data_projection'];assert out['status']=='SUPPLIED_STATIC_RELATIONS_MATCH' and 'direct_session' not in out
