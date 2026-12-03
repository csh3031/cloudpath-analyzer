"""H2g.1n: nested/empty dynamic evidence and inactive declaration inspection."""
import copy
import json
import pytest
from backend.iac.dynamic_declaration import audit_hcl_dynamic_blocks, inspect_inactive_resource
from backend.iac.terraform_parser import resolve_root_documents
from test_local_modules import expand, mod, resource


def dynamic(label, expr, body, iterator=None):
    return {label:{'for_each':expr,'content':[body],**({'iterator':iterator} if iterator else {})}}


def schema(mode='list', minimum=0):
    leaf={'attributes':{'port':{'required':True},'id':{'computed':True}}}
    outer={'attributes':{'name':{'required':True}},'block_types':{'child':{'nesting_mode':'list','block':leaf,'min_items':minimum}}}
    return {'block_types':{'outer':{'nesting_mode':mode,'block':outer}}}


def run(attrs, *, inactive=False, block=None, docs=None):
    scope=[];resolve_root_documents(docs or [{}],_scope_export=scope)
    return audit_hcl_dynamic_blocks(attrs,block or schema(),scope[0],inactive=inactive)


def nested(expr=None):
    return {'dynamic':[dynamic('outer',expr if expr is not None else [[1,2],[],[3]], {'name':'${outer.key}','dynamic':[dynamic('child','${outer.value}',{'port':'${child.value}'})]})]}


@pytest.mark.parametrize('collection,emitted,empty', [([[1,2],[],[3]],6,1),([],0,1),({},0,1),({'a':[1],'b':[2,3]},5,0),([[],[]],2,2)])
def test_nested_counts(collection,emitted,empty):
    attrs=nested(collection);before=copy.deepcopy(attrs);r=run(attrs)
    assert r['status']=='BOUNDED_BLOCK_EVIDENCE_ONLY',r
    assert (r['dynamic_blocks_emitted'],r['empty_dynamic_occurrences'])==(emitted,empty)
    assert attrs==before and not r['session_admission_changed']
    assert r['terraform_validation']==r['provider_validation']=='NOT_PERFORMED'


def test_shadowing_and_sibling_restore():
    a=nested([[1,2],[3]])
    body=a['dynamic'][0]['outer']['content'][0]
    body['dynamic']=[dynamic('child','${outer.value}',{'port':'${outer.value}'},'outer'),dynamic('child','${outer.value}',{'port':'${child.value}'})]
    r=run(a);assert r['dynamic_blocks_emitted']==8,r


def test_static_dynamic_mix():
    a=nested([[1]]);a['outer']=[{'name':'static','dynamic':[dynamic('child',[1,2],{'port':'${child.value}'})]}]
    assert run(a)['dynamic_blocks_emitted']==4


@pytest.mark.parametrize('case,issue',[('missing','REQUIRED_ATTRIBUTE_MISSING'),('typo','UNRECOGNIZED_FIELD'),('computed','COMPUTED_ONLY_FIELD_PRESENT'),('label','NESTED_SCHEMA_UNSUPPORTED'),('iterator','DYNAMIC_DECLARATION_UNSUPPORTED'),('content','DYNAMIC_DECLARATION_UNSUPPORTED')])
@pytest.mark.parametrize('inactive',[True,False])
def test_invalid_empty_template(case,issue,inactive):
    a=nested([]);d=a['dynamic'][0]['outer']['content'][0]['dynamic'][0];b=d['child']['content'][0]
    if case=='missing':b.pop('port')
    if case=='typo':b['typo']='secret'
    if case=='computed':b['id']='secret'
    if case=='label':d['typo']=d.pop('child')
    if case=='iterator':d['child']['iterator']='var'
    if case=='content':d['child']['content']=[]
    r=run(a,inactive=inactive);assert issue in r['findings'],r
    assert r['dynamic_blocks_emitted'] is None and 'secret' not in json.dumps(r)


@pytest.mark.parametrize('expr',['${var.missing}',1,True,'${file("secret")}'])
def test_unresolved(expr):
    r=run(nested(expr));assert 'DYNAMIC_COLLECTION_UNRESOLVED' in r['findings'] and r['dynamic_blocks_emitted'] is None


def test_sensitive_collection():
    r=run(nested('${var.secret}'),docs=[{'variable':[{'secret':{'sensitive':True,'default':[[1]]}}]}])
    assert 'DYNAMIC_COLLECTION_UNRESOLVED' in r['findings']


def test_empty_cardinality():
    r=run(nested([[]]),block=schema(minimum=1));assert 'BLOCK_CARDINALITY_MISMATCH' in r['findings']


def test_inactive_does_not_evaluate():
    a=nested('${var.missing}');r=audit_hcl_dynamic_blocks(a,schema(),lambda *_:pytest.fail('evaluated inactive template'),inactive=True)
    assert r['activity']=='INACTIVE_DECLARATION_ONLY' and r['dynamic_blocks_emitted']==0 and not r['findings']


@pytest.mark.parametrize('repeat',[{'count':0},{'for_each':{}}])
@pytest.mark.parametrize('malformed',[False,True])
def test_inactive_module_active_sibling(repeat,malformed):
    a=nested([])
    if malformed:a['dynamic'][0]['outer']['content'][0]['dynamic'][0]['child']['content']=[]
    d={'main.tf':{'module':[mod('unused','./unused',**repeat),mod('active','./active')]},'unused/main.tf':{'resource':[resource('aws_lb_listener','x',**a)]},'active/main.tf':{'resource':[resource('aws_vpc','x',cidr_block='10.0.0.0/16')]}}
    before=copy.deepcopy(d);r,_,w,c=expand(d)
    assert d==before and [x.id for x in r]==['module.active.aws_vpc.x']
    assert 'Empty local Module resource schema validation pending' in w
    assert ('Empty local Module resource declaration: DYNAMIC_DECLARATION_UNSUPPORTED' in w)==malformed


@pytest.mark.parametrize('attrs,issue',[({'count':-1},'INVALID_LITERAL_COUNT'),({'count':True},'INVALID_LITERAL_COUNT'),({'for_each':[]},'INVALID_LITERAL_FOR_EACH'),({'count':0,'for_each':{}},'CONFLICTING_REPETITION')])
def test_inactive_resource_repetition(attrs,issue):
    assert issue in inspect_inactive_resource(attrs)


def test_actual_hcl_nested_and_empty():
    import hcl2
    d=hcl2.loads('''resource "aws_example" "sample" {
      dynamic "outer" {
        for_each = [[1,2],[],[3]]
        iterator = group_item
        content {
          name = group_item.key
          dynamic "child" {
            for_each = group_item.value
            content { port = child.value }
          }
        }
      }
    }''')
    from backend.iac.terraform_parser import clean_value
    a=next(v for k,v in d['resource'][0].items() if clean_value(k)=='aws_example')
    a=next(v for k,v in a.items() if clean_value(k)=='sample')
    r=run(a);assert (r['dynamic_blocks_emitted'],r['empty_dynamic_occurrences'])==(6,1),r


@pytest.mark.parametrize('meta',['count = 0','for_each = {}'])
def test_actual_hcl_inactive_module(meta):
    from backend.iac.upload_snapshot import load_snapshot
    from test_module_session import zip_bytes
    r,_,s=load_snapshot([zip_bytes({'main.tf':f'module "unused" {{\n source="./unused"\n {meta}\n}}', 'unused/main.tf':'resource "aws_security_group" "x" {\n dynamic "ingress" {\n for_each=[]\n content { from_port=443 }\n }\n}'})],root='.')
    assert not r and s['analysis_restricted'] and 'Empty local Module resource schema validation pending' in s['warnings']


@pytest.mark.parametrize('meta,activity',[({'count':0},'INACTIVE_DECLARATION_ONLY'),({'for_each':{}},'INACTIVE_DECLARATION_ONLY'),({'for_each':'${toset([])}'},'INACTIVE_DECLARATION_ONLY'),({'count':1},'RESOURCE_REPETITION_NOT_EXPANDED'),({'for_each':{'a':1}},'RESOURCE_REPETITION_NOT_EXPANDED'),({'count':'${var.missing}'},'RESOURCE_REPETITION_NOT_EXPANDED'),({},'NOT_RESOURCE_INSTANCE_VALIDATED')])
def test_document_resource_activity(meta,activity):
    from backend.iac.dynamic_declaration import audit_hcl_dynamic_document
    a=nested([[1]]);a.update(meta)
    r=audit_hcl_dynamic_document([{'resource':[resource('aws_example','x',**a)]}],'aws_example','x',schema())
    assert r['activity']==activity,r
    assert r['attribute_value_validation']=='NOT_PERFORMED' and not r['session_admission_changed']
    if activity=='INACTIVE_DECLARATION_ONLY':assert r['dynamic_blocks_emitted']==0
    elif activity=='RESOURCE_REPETITION_NOT_EXPANDED':assert r['dynamic_blocks_emitted'] is None
    else:assert r['dynamic_blocks_emitted']==2


def test_document_duplicate():
    from backend.iac.dynamic_declaration import audit_hcl_dynamic_document
    d={'resource':[resource('aws_example','x'),resource('aws_example','x')]}
    with pytest.raises(ValueError,match='Exactly one'):audit_hcl_dynamic_document([d],'aws_example','x',schema())


def test_cli_offline(monkeypatch,tmp_path,capsys):
    import sys
    from types import SimpleNamespace
    from scripts.audit_terraform_hcl_dynamic import main
    from backend.iac.provider_schema_audit import AWS
    h=tmp_path/'test.tf';h.write_text(json.dumps({'resource':[resource('aws_example','x',**nested([[1]]))]}))
    s=tmp_path/'schema.json';s.write_text(json.dumps({'format_version':'1.0','provider_schemas':{AWS:{'resource_schemas':{'aws_example':{'block':schema()}}}}}))
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    assert main(['--hcl',str(h),'--schema',str(s),'--resource-type','aws_example','--resource-name','x'])==0
    r=json.loads(capsys.readouterr().out);assert r['dynamic_blocks_emitted']==2 and r['source_authenticity']=='NOT_INDEPENDENTLY_VERIFIED'


def test_work_limit():
    r=run(nested([list(range(128))]*128))
    assert r['status']=='PARTIAL_OR_UNRESOLVED' and r['dynamic_blocks_emitted'] is None
