"""Coexisting input values and exact repeated managed resource corroboration."""
import base64,copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.upload_snapshot import load_snapshot
from backend.iac.plan_adapter import load_plan
from backend.iac.integrated_declaration_evidence import integrated_comparison
from test_h2g_integrated_k import inputs,entry
from test_h2g_session_projection import request_data


def run(monkeypatch,h,d,s,overrides=None,source='aws_instance.a'):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    entries=[entry(h)]
    if overrides is not None:entries.append({'name':'values.tfvars','content_base64':base64.b64encode(json.dumps(overrides).encode()).decode()})
    raw=json.dumps(d).encode();hs=load_snapshot(entries);ps=load_plan(raw);before=copy.deepcopy((hs,ps,entries,h,d,s))
    result=integrated_comparison(hs,ps,entries,raw,s,session=request_data(source_resource=source))
    assert (hs,ps,entries,h,d,s)==before and hs[2]['analysis_restricted']
    out=result['supplied_hcl_data_projection'];assert not out['session_admission_changed'] and not out['live_observation']
    return out


def addvar(h,d,name,typ,raw,actual):
    h.setdefault('variable',[]).append({name:{'type':typ,'default':raw}})
    d.setdefault('variables',{})[name]={'value':actual}
    d['configuration']['root_module'].setdefault('variables',{})[name]={'default':actual}

@pytest.mark.parametrize('selector',[False,True])
@pytest.mark.parametrize('typ,raw,actual',[('string','"env-test"','env-test'),('number',42,42),('bool',True,True),('list(string)',['"a"','"b"'],['a','b']),('map(number)',{'a':1},{'a':1})])
@pytest.mark.parametrize('override',[False,True])
def test_coexisting_variables(monkeypatch,selector,typ,raw,actual,override):
    h,d,s,body,row,decl=inputs()
    if selector:
        val=row['values']['id'];addvar(h,d,'selector','string','"'+val+'"',val);body['id']='${var.selector}';decl['expressions']['id']={'references':['var.selector']}
    addvar(h,d,'general',typ,raw,actual)
    out=run(monkeypatch,h,d,s,{'general':raw} if override else None)
    assert out['status']=='SUPPLIED_STATIC_RELATIONS_MATCH',out
    assert out['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT'
    assert out.get('corroborated_selector_variables',0)==int(selector)

@pytest.mark.parametrize('fault',['sensitive','plan_sensitive','cfg_sensitive','missing','extra','type','value','default','invalid_override','opaque_set','invalid_nullable'])
def test_coexisting_restricted(monkeypatch,fault):
    h,d,s,*_=inputs();addvar(h,d,'general','number',42,42)
    v=h['variable'][0]['general'];p=d['variables'];c=d['configuration']['root_module']['variables'];over=None
    if fault=='sensitive':v['sensitive']=True
    elif fault=='plan_sensitive':p['general']['sensitive']=True
    elif fault=='cfg_sensitive':c['general']['sensitive']=True
    elif fault=='missing':p.clear()
    elif fault=='extra':p['extra']={'value':'private-value'}
    elif fault=='type':v['type']='bool'
    elif fault=='value':p['general']['value']=43
    elif fault=='default':c['general']['default']=43
    elif fault=='invalid_override':over={'general':43}
    elif fault=='opaque_set':v.update(type='set(string)',default=['"a"']);p['general']['value']=['a'];c['general']['default']=['a']
    elif fault=='invalid_nullable':v['nullable']=1;c['general']['nullable']=1
    out=run(monkeypatch,h,d,s,over);assert out['status']=='RESTRICTED' and 'direct_session' not in out and 'private-value' not in repr(out)

@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('fault',[None,'count_mismatch','wrong_relation','wrong_reference'])
def test_repeated_consumer(monkeypatch,mode,fault):
    h,d,s,body,row,decl=inputs();base='aws_instance.a';key=0 if mode=='count' else 'a';suffix='[0]' if mode=='count' else '["a"]';addr=base+suffix
    attrs=next(x['aws_instance']['a'] for x in h['resource'] if 'a' in x.get('aws_instance',{}));field='count' if mode=='count' else 'for_each';rep=1 if mode=='count' else {'a':True};attrs[field]=rep
    root=d['configuration']['root_module'];cfg=next(x for x in root['resources'] if x['address']==base);cfg[field+'_expression']={'constant_value':rep}
    planned=next(x for x in d['planned_values']['root_module']['resources'] if x['address']==base);planned.update(address=addr,index=key)
    change=next(x for x in d['resource_changes'] if x['address']==base);change.update(address=addr,index=key)
    if fault=='count_mismatch':attrs[field]=2 if mode=='count' else {'a':True,'b':True}
    elif fault=='wrong_relation':attrs['subnet_id']='${aws_subnet.b.id}'
    elif fault=='wrong_reference':cfg['expressions']['subnet_id']={'references':['aws_subnet.a.id']}
    out=run(monkeypatch,h,d,s,source=addr)
    assert out['status']==('RESTRICTED' if fault else 'SUPPLIED_STATIC_RELATIONS_MATCH'),out
    if not fault:assert out['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT',out

def nested_case(monkeypatch,depth,kind,mode,alias,module_mode=None,fault=None):
    import io,zipfile
    from test_h2g_integrated_i import nest
    h,d,s,body,row,decl=inputs(kind,mode,alias)
    child=copy.deepcopy(h);child.pop('provider')
    for block in child['resource']+child['data']:
        for names in block.values():
            for attrs in names.values():attrs.pop('provider',None)
    root={k:copy.deepcopy(h[k]) for k in ('terraform','provider')};root['module']=[{'net':{'source':'"./net"','providers':{'aws':'${aws.private-alias}' if alias else '${aws}'}}}]
    n=nest(d,lambda r:True)
    files={'main.tf':root,'net/main.tf':child}
    prefix='module.net.'
    if depth==2:
        wrapper={'terraform':copy.deepcopy(h['terraform']),'module':[{'inner':{'source':'"./inner"','providers':{'aws':'${aws}'}}}]};files['net/main.tf']=wrapper;files['net/inner/main.tf']=child
        nest(d,lambda r:True,name='inner',parent=n,source='./inner');prefix+='module.inner.'
    if module_mode:
        call=root['module'][0]['net'];cfg_call=d['configuration']['root_module']['module_calls']['net'];field='count' if module_mode=='count' else 'for_each';rep=1 if module_mode=='count' else {'node':True};suffix='[0]' if module_mode=='count' else '["node"]';call[field]=rep;cfg_call[field+'_expression']={'constant_value':rep}
        def qualify(node):
            node['address']=node['address'].replace('module.net','module.net'+suffix,1)
            for r in node.get('resources',[]):r['address']=r['address'].replace('module.net','module.net'+suffix,1)
            for c in node.get('child_modules',[]):qualify(c)
        qualify(d['planned_values']['root_module']['child_modules'][0])
        for change in d['resource_changes']:
            change['address']=change['address'].replace('module.net','module.net'+suffix,1);change['module_address']=change['module_address'].replace('module.net','module.net'+suffix,1)
        prefix=prefix.replace('module.net','module.net'+suffix,1)
    if fault=='selector':next(iter(next(iter(child['data'][0].values())).values()))['id']='${aws_subnet.b.id}'
    elif fault=='cross_scope':next(iter(next(iter(child['data'][0].values())).values()))['id']='${module.other.aws_subnet.a.id}'
    elif fault=='child_variable':next(iter(next(iter(child['data'][0].values())).values()))['id']='${var.selector}'
    elif fault=='source':root['module'][0]['net']['source']='"./missing"'
    elif fault=='mapping':root['module'][0]['net']['providers']['aws']='${aws.other}'
    elif fault=='mask':next(c for c in d['resource_changes'] if c['mode']=='data')['change']['after_sensitive']={'id':True}
    elif fault=='count':root['module'][0]['net']['count']=2
    elif fault=='consumer':next(x['aws_instance']['a'] for x in child['resource'] if 'a' in x.get('aws_instance',{}))['subnet_id']='${aws_subnet.b.id}'
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        for name,doc in files.items():z.writestr(name,json.dumps(doc))
    entries=[{'name':'project.zip','content_base64':base64.b64encode(buf.getvalue()).decode()}]
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));raw=json.dumps(d).encode();hs=load_snapshot(entries,root='.');ps=load_plan(raw);before=copy.deepcopy((hs,ps,entries,d,s))
    out=integrated_comparison(hs,ps,entries,raw,s,root='.',session=request_data(source_resource=prefix+'aws_instance.a',destination_resource=prefix+'aws_instance.b'))['supplied_hcl_data_projection']
    assert (hs,ps,entries,d,s)==before and hs[2]['analysis_restricted']
    assert out['status']==('RESTRICTED' if fault else 'SUPPLIED_STATIC_RELATIONS_MATCH'),(out,ps[2]['warnings'])
    if fault:assert 'direct_session' not in out
    else:assert out['scope']=='SUPPLIED_LOCAL_MODULE_HCL_PLAN_DATA_RELATIONS' and out['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT',out

@pytest.mark.parametrize('depth',[1,2])
@pytest.mark.parametrize('kind',['vpc','subnet','sg'])
@pytest.mark.parametrize('mode',['single','count','map'])
@pytest.mark.parametrize('alias',[False,True])
def test_nested_data(monkeypatch,depth,kind,mode,alias):nested_case(monkeypatch,depth,kind,mode,alias)

@pytest.mark.parametrize('depth',[1,2])
@pytest.mark.parametrize('module_mode',['count','map'])
def test_nested_repeated_module(monkeypatch,depth,module_mode):nested_case(monkeypatch,depth,'subnet','count',True,module_mode)

@pytest.mark.parametrize('fault',['selector','cross_scope','child_variable','source','mapping','mask','count','consumer'])
def test_nested_restricted(monkeypatch,fault):nested_case(monkeypatch,2,'subnet','single',True,'count',fault)

@pytest.mark.parametrize('override',[False,True])
def test_used_general_variable(monkeypatch,override):
    h,d,s,*_=inputs();a=next(x['aws_instance']['a'] for x in h['resource'] if 'a' in x.get('aws_instance',{}));ip=a['private_ip'];addvar(h,d,'ip','string',ip,ip);a['private_ip']='${var.ip}'
    out=run(monkeypatch,h,d,s,{'ip':ip} if override else None);assert out['status']=='SUPPLIED_STATIC_RELATIONS_MATCH' and out['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT',out

