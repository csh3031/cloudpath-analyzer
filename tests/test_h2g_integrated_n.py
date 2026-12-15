"""H2 final bounded input corrections; no provider execution or live admission."""
import base64, copy, io, json, sys, zipfile
from types import SimpleNamespace
import pytest
from backend.iac.hcl_data_projection import _child_variables
from backend.iac.integrated_declaration_evidence import integrated_comparison
from backend.iac.plan_adapter import load_plan
from backend.iac.upload_snapshot import load_snapshot
from backend.iac.terraform_parser import resolve_root_documents
from backend.iac.dynamic_declaration import inspect_inactive_resource
from backend.iac.cross_input_audit import compare_snapshots
from test_h2g_integrated_k import inputs
from test_h2g_integrated_i import nest
from test_h2g_integrated_m import addvar
from test_h2g_session_projection import request_data
from test_upload_snapshot import _h2c_snapshot, _indexed_doc
from test_local_modules import expand, mod, resource
from test_h2g_icmp_route_comparison import icmp_rule
from test_h2g_standalone_policy_comparison import ACL
from test_h2g_prefix_list_entries import parent, entry, A
from test_cross_input_audit import snap, PLAN
from test_iac_common_model import r

@pytest.mark.parametrize('depth',[1,2])
@pytest.mark.parametrize('mode',['default','literal','parent'])
@pytest.mark.parametrize('fault',[None,'wrong_value','wrong_config','sensitive','missing'])
def test_child_selector(monkeypatch,depth,mode,fault):
    h,d,s,body,row,decl=inputs(alias=False);ident=row['values']['id'];body['id']='${var.selector}';decl['expressions']['id']={'references':['var.selector']}
    child=copy.deepcopy(h);child.pop('provider');root={k:copy.deepcopy(h[k]) for k in ('provider','terraform')}
    root['module']=[mod('net','./net',providers={'aws':'${aws}'})];n=nest(d,lambda r:True);files={'main.tf':root,'net/main.tf':child};cfg_call=d['configuration']['root_module']['module_calls']['net'];call=root['module'][0]['net'];prefix='module.net.'
    if depth==2:
        wrapper={'terraform':copy.deepcopy(h['terraform']),'module':[mod('inner','./inner',providers={'aws':'${aws}'})]};files['net/main.tf']=wrapper;files['net/inner/main.tf']=child
        nest(d,lambda r:True,name='inner',parent=n,source='./inner');cfg_call=n[0]['module_calls']['inner'];call=wrapper['module'][0]['inner'];prefix+='module.inner.'
    spec={'type':'string'};cv={};child['variable']=[{'selector':spec}];cfg_call['module']['variables']={'selector':cv}
    if mode=='default':spec['default']=ident;cv['default']=ident
    elif mode=='literal':call['selector']=ident;cfg_call['expressions']={'selector':{'constant_value':ident}}
    else:
        addvar(root,d,'selector','string',ident,ident)
        if depth==2:
            wrapper['variable']=[{'selector':{'type':'string'}}];n[0]['variables']={'selector':{}}
            root['module'][0]['net']['selector']='${var.selector}';d['configuration']['root_module']['module_calls']['net']['expressions']={'selector':{'references':['var.selector']}}
        call['selector']='${var.selector}';cfg_call['expressions']={'selector':{'references':['var.selector']}}
    if fault=='wrong_value':
        if mode=='default':spec['default']=cv['default']='wrong'
        elif mode=='literal':call['selector']='wrong';cfg_call['expressions']['selector']['constant_value']='wrong'
        else:root['variable'][0]['selector']['default']='wrong';d['variables']['selector']['value']='wrong';d['configuration']['root_module']['variables']['selector']['default']='wrong'
    elif fault=='wrong_config':
        if mode=='default':cv['default']='wrong'
        elif mode=='literal':cfg_call['expressions']['selector']['constant_value']='wrong'
        else:cfg_call['expressions']['selector']['references']=['var.wrong']
    elif fault=='sensitive':spec['sensitive']=True;cv['sensitive']=True
    elif fault=='missing':cfg_call['module']['variables'].clear()
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        for name,doc in files.items():z.writestr(name,json.dumps(doc))
    entries=[{'name':'project.zip','content_base64':base64.b64encode(buf.getvalue()).decode()}]
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));raw=json.dumps(d).encode();hs=load_snapshot(entries,root='.');ps=load_plan(raw);before=copy.deepcopy((hs,ps,entries,d,s))
    out=integrated_comparison(hs,ps,entries,raw,s,root='.',session=request_data(source_resource=prefix+'aws_instance.a',destination_resource=prefix+'aws_instance.b'))['supplied_hcl_data_projection']
    assert (hs,ps,entries,d,s)==before and hs[2]['analysis_restricted'] and not out['session_admission_changed']
    assert out['status']==('RESTRICTED' if fault else 'SUPPLIED_STATIC_RELATIONS_MATCH'),(out,ps[2]['warnings'])
    if fault:assert 'direct_session' not in out
    else:assert out['corroborated_selector_variables']==1 and out['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT',out

@pytest.mark.parametrize('field,value,expected',[('icmp_type',128,128),('icmp_code',0,0),('icmp_code',-1,-1),('icmp_type',256,'${var.x}'),('icmp_code',True,'${var.x}'),('ipv6_cidr_block','2001:db8::/32','2001:db8::/32'),('ipv6_cidr_block','192.0.2.0/24','${var.x}'),('ipv6_cidr_block','2001:db8::1/32','${var.x}')])
def test_policy_values(field,value,expected):
    d={'variable':[{'x':{'default':value}}],'resource':[resource('aws_network_acl','a',ingress=[{field:'${var.x}'}])]};before=copy.deepcopy(d)
    out,_=resolve_root_documents([d]);assert out[0]['resource'][0]['aws_network_acl']['a']['ingress'][0][field]==expected and d==before

@pytest.mark.parametrize('mode',['inline','standalone'])
@pytest.mark.parametrize('family,cidr',[('IPv4','192.0.2.0/24'),('IPv6','2001:db8::/32')])
@pytest.mark.parametrize('fault',[None,'unknown','sensitive','host_bits'])
def test_prefix_declaration(monkeypatch,mode,family,cidr,fault):
    value=cidr if fault!='host_bits' else ('192.0.2.1/24' if family=='IPv4' else '2001:db8::1/32')
    p=resource('aws_ec2_managed_prefix_list','a',address_family='${var.family}',max_entries='${var.capacity}')
    d={'variable':[{'family':{'default':family}},{'capacity':{'default':4}},{'prefix':{'default':value}}],'resource':[p]}
    if mode=='inline':p['aws_ec2_managed_prefix_list']['a']['entry']=[{'cidr':'${var.prefix}'}]
    else:d['resource'].append(resource('aws_ec2_managed_prefix_list_entry','a',prefix_list_id='${'+A+'.id}',cidr='${var.prefix}'))
    if fault=='unknown':d['variable'][2]['prefix'].pop('default')
    if fault=='sensitive':d['variable'][2]['prefix']['sensitive']=True
    h=_h2c_snapshot(d,monkeypatch);p=snap([parent(address_family=family),entry(cidr=cidr)],PLAN,{A:{'entry':'NOT_PROVIDED'}})
    out=compare_snapshots(h,p);assert out['connectivity']=='NOT_EVALUATED';assert out['prefix_list_declarations'][0]['status']==('NOT_COMPARABLE' if fault else 'SAME_DECLARED_PREFIX_LIST')

@pytest.mark.parametrize('repeat',[{'count':0},{'for_each':{}}])
@pytest.mark.parametrize('scope',['var','local'])
@pytest.mark.parametrize('declared',[True,False])
def test_inactive_root(monkeypatch,repeat,scope,declared):
    d=_indexed_doc();attrs=dict(repeat,cidr_block='${'+scope+'.unavailable}')
    if declared:
        if scope=='var':d.setdefault('variable',[]).append({'unavailable':{'sensitive':True,'default':'private-value'}})
        else:d.setdefault('locals',[]).append({'unavailable':'${file("private-value")}'})
    d['resource'].append(resource('aws_vpc','inactive',**attrs));before=copy.deepcopy(d)
    rr,_,ss=_h2c_snapshot(d,monkeypatch);assert d==before and not any(x.id.startswith('aws_vpc.inactive') for x in rr)
    assert ('Inactive resource declaration: UNDECLARED_INACTIVE_'+('VARIABLE' if scope=='var' else 'LOCAL') in ss['warnings'])==(not declared)
    assert 'private-value' not in repr(ss)

@pytest.mark.parametrize('field',['count','for_each'])
def test_inactive_null_repetition(field):
    assert ('INVALID_LITERAL_COUNT' if field=='count' else 'INVALID_LITERAL_FOR_EACH') in inspect_inactive_resource({field:None})

@pytest.mark.parametrize('scope',['var','local'])
def test_inactive_module(scope):
    d={'main.tf':{'module':[mod('unused','./unused',count=0),mod('active','./active')]},'unused/main.tf':{'resource':[resource('aws_vpc','x',cidr_block='${'+scope+'.missing}')]},'active/main.tf':{'resource':[resource('aws_vpc','x',cidr_block='10.0.0.0/16')]}}
    r,_,w,_=expand(d);assert [x.id for x in r]==['module.active.aws_vpc.x'];assert 'Empty local Module resource declaration: UNDECLARED_INACTIVE_'+('VARIABLE' if scope=='var' else 'LOCAL') in w
