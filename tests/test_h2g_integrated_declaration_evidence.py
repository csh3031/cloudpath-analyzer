import base64,copy,io,json,sys,zipfile
from types import SimpleNamespace
import pytest
from backend.iac.integrated_declaration_evidence import correlate, integrated_comparison, project_documents
from backend.iac.module_provider_evidence import compare_module_providers
from test_h2g_module_provider_evidence import inputs,requirement
from test_cross_input_audit import snap,HCL,PLAN
from test_iac_common_model import r


def pair():
    h,p,s=inputs(); h['.'][0]['resource'][0]['aws_vpc']['v']['cidr_block']='10.0.0.0/16'; h['.'][0].pop('module');del h['child'];p['configuration']['root_module'].pop('module_calls');p['planned_values']={'root_module':{'resources':[{'address':'aws_vpc.v','mode':'managed'}]}}
    rs=[r('aws_vpc.v',cidr_block='10.0.0.0/16')];return h,p,s,snap(rs,HCL),snap(rs,PLAN)


def test_visible_projection():
    h,p,s,l,b=pair();e=compare_module_providers(h,p,s);before=copy.deepcopy((l,b,e));out=correlate(l,b,e)
    assert out['status']=='VISIBLE_DECLARATION_PROJECTION_MATCH' and not out['reasons'] and out['instance_coverage']=='NOT_VERIFIED' and not out['session_admission_changed']
    assert (l,b,e)==before

@pytest.mark.parametrize('case,reason',[('alias','DECLARATION_PROJECTION_GAPS'),('schema','DECLARATION_PROJECTION_GAPS'),('missing','DECLARATION_PROJECTION_GAPS'),('data','DECLARATION_PROJECTION_GAPS'),('zero','DECLARATION_PROJECTION_GAPS'),('different_keys','PROJECTED_INSTANCE_IDENTITIES_DIFFER'),('unsupported','UNSUPPORTED_PROJECTED_ADDRESSES'),('missing_plan','PLAN_INSTANCE_EVIDENCE_INCOMPLETE'),('partial','PLAN_INSTANCE_EVIDENCE_INCOMPLETE'),('no_child','MODULE_SOURCE_GAPS')])
def test_restrictions(case,reason):
    h,p,s,l,b=pair();cfg=p['configuration'];row=cfg['root_module']['resources'][0]
    if case=='alias':row['provider_config_key']='opaque!2'
    if case=='schema':row['schema_version']=999
    if case=='missing':h['.'][0]['resource']=[]
    if case=='data':h['.'][0]['data']=[{'aws_vpc':{'extra':{}}}]
    if case=='zero':row['count_expression']={'constant_value':0}
    if case=='different_keys':
        l=snap([r('aws_vpc.v[0]')],HCL);b=snap([r('aws_vpc.v[1]')],PLAN);p['planned_values']['root_module']['resources'][0]['address']='aws_vpc.v[1]'
    if case=='unsupported':l=([r('aws_vpc.v["private.key"]')],l[1],l[2])
    if case=='missing_plan':del p['planned_values']
    if case=='partial':p['planned_values']['root_module']['resources'].append({'address':'aws_vpc.v["private.key"]'})
    if case=='no_child':h['.'][0]['module']=[{'unavailable':{'source':'./missing'}}]
    out=correlate(l,b,compare_module_providers(h,p,s));assert reason in out['reasons'] and out['status']=='DECLARATION_PROJECTION_GAPS' and 'private.key' not in json.dumps(out)


def test_nested_root():
    h,p,s=inputs();h={'env/root':h['.'],'env/root/child':h['child']};out=compare_module_providers(h,p,s,root='env/root');assert out['counts']['DECLARATION_MATCH']==3


def entry(name,raw):return {'name':name,'content_base64':base64.b64encode(raw).decode()}


def test_zip_selected_root(monkeypatch):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));h,p,s=inputs();buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        z.writestr('env/main.tf',json.dumps(h['.'][0]));z.writestr('env/child/main.tf',json.dumps(h['child'][0]));z.writestr('env/vars.tfvars','not parsed for declaration evidence')
    project,selected=project_documents([entry('project.zip',buf.getvalue())],'env','env/vars.tfvars');assert selected=='env' and set(project)=={'env','env/child'} and compare_module_providers(project,p,s,root=selected)['counts']['DECLARATION_MATCH']==3

@pytest.mark.parametrize('bad',[False,True])
def test_integrated_session_gate(monkeypatch,bad):
    from backend.iac import integrated_declaration_evidence as mod
    h,p,s,l,b=pair();monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));calls=[]
    monkeypatch.setattr(mod,'compare_direct_sessions',lambda *args: calls.append(args) or {'status':'ENGINE_RESULT'})
    if bad:p['configuration']['root_module']['resources'][0]['schema_version']=999
    result=integrated_comparison(l,b,[entry('main.tf',json.dumps(h['.'][0]).encode())],json.dumps(p).encode(),s,session={})
    assert bool(calls)==(not bad) and result['direct_session']['status']==('NOT_COMPARABLE' if bad else 'ENGINE_RESULT') and result['connectivity']=='NOT_EVALUATED'


def test_cli_same_input(monkeypatch,tmp_path,capsys):
    from scripts import compare_terraform_inputs as cli
    h,p,s,l,b=pair();monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));calls=[]
    def loader(entries,**kw):calls.append(entries);return l if len(calls)==1 else b
    monkeypatch.setattr(cli,'load_snapshot',loader)
    f=tmp_path/'main.tf';g=tmp_path/'plan.json';v=tmp_path/'schema.json';f.write_text(json.dumps(h['.'][0]));g.write_text(json.dumps(p));v.write_text(json.dumps(s))
    assert cli.main(['--hcl',str(f),'--plan',str(g),'--schema',str(v)])==0
    out=json.loads(capsys.readouterr().out);assert out['declaration_projection']['status']=='VISIBLE_DECLARATION_PROJECTION_MATCH' and len(out['provider_schema_sha256'])==64

@pytest.mark.parametrize('kw,expected',[({},'REACHABLE'),({'destination_port':5432},'BLOCKED'),({'complete_config':False},'UNKNOWN')])
def test_real_engine_comparison(monkeypatch,kw,expected):
    from test_iac_integration_clearance import pair as network_pair
    from test_plan_session import fixture
    from test_h2g_session_projection import request_data
    from backend.iac.provider_schema_audit import AWS
    p=fixture();schema={'format_version':'1.0','provider_schemas':{AWS:{'resource_schemas':{}}}};doc=requirement();doc['resource']=[]
    for row in p['configuration']['root_module']['resources']:
        typ,name=row['address'].split('.');row.update(type=typ,name=name,schema_version=0,expressions={});schema['provider_schemas'][AWS]['resource_schemas'][typ]={'version':0,'block':{'attributes':{}}};doc['resource'].append({typ:{name:{}}})
    h,b=network_pair(monkeypatch,p,implicit_hcl_local=True)
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    result=integrated_comparison(h,b,[entry('main.tf',json.dumps(doc).encode())],json.dumps(p).encode(),schema,session=request_data(**kw))
    assert result['declaration_projection']['status']=='VISIBLE_DECLARATION_PROJECTION_MATCH',result['declaration_projection']
    assert result['direct_session']['hcl']['prediction']==result['direct_session']['plan']['prediction']==expected
