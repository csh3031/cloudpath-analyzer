"""Regression for the observed python-hcl2 8.2.0 provider object key shape."""
import copy
import pytest
from backend.iac.terraform_parser import normalize_provider_requirement_keys
from backend.iac.upload_snapshot import root_provider_scope_issues
from backend.iac.provider_binding_evidence import _hcl
from test_h2g_integrated_k import inputs, compare

@pytest.mark.parametrize('fault',[None,'wrong_source','missing_source','unknown_key','duplicate_source','duplicate_version','duplicate_aliases'])
def test_provider_keys(fault):
    body={'"source"':'"hashicorp/aws"','"version"':'"~> 6.0"'}
    if fault=='wrong_source':body['"source"']='"example/aws"'
    if fault=='missing_source':body.pop('"source"')
    if fault=='unknown_key':body['"profile"']='"private-value"'
    if fault=='duplicate_source':body['source']='"hashicorp/aws"'
    if fault=='duplicate_version':body['version']='"~> 6.0"'
    if fault=='duplicate_aliases':body.update({'configuration_aliases':[], '"configuration_aliases"':[]})
    doc={'terraform':[{'required_providers':[{'aws':body,'__is_block__':True}],'__is_block__':True}], 'provider':[{ '"aws"':{'region':'"ap-northeast-2"','__is_block__':True}}], 'locals':[{'other':{'"source"':'"unchanged"'}}]}
    before=copy.deepcopy(doc)
    if fault and fault.startswith('duplicate'):
        with pytest.raises(ValueError,match='Duplicate provider requirement object key'):normalize_provider_requirement_keys(doc)
    else:
        out=normalize_provider_requirement_keys(doc)
        assert out['locals']==doc['locals']
        assert bool(root_provider_scope_issues([out]))==bool(fault)
        assert normalize_provider_requirement_keys(out)==out
    assert doc==before

@pytest.mark.parametrize('kind',['vpc','subnet','sg'])
@pytest.mark.parametrize('fault',[None,'wrong_source','unknown_key'])
def test_projection_provider_key_shape(monkeypatch,kind,fault):
    h,d,s,*_=inputs(kind=kind,alias=False)
    body=h['terraform'][0]['required_providers'][0]['aws'];body['"source"']=body.pop('source')
    if fault=='wrong_source':body['"source"']='"example/aws"'
    if fault=='unknown_key':body['"profile"']='"private-value"'
    out,_=compare(monkeypatch,h,d,s)
    # Unknown requirement keys must still fail the derived HCL admission gate.
    assert out['status']==('RESTRICTED' if fault else 'SUPPLIED_STATIC_RELATIONS_MATCH'),out
    assert 'private-value' not in repr(out)

# Diagnostic-shaped inputs, not a replacement for the separately executed
# real HCL acceptance probes. Reconstruct only the observed fixture shape.
import json, sys, io, zipfile, base64
from types import SimpleNamespace
from test_h2g_integrated_i import nest
from test_h2g_session_projection import request_data
from backend.iac.upload_snapshot import load_snapshot
from backend.iac.plan_adapter import load_plan
from backend.iac.integrated_declaration_evidence import integrated_comparison

def _observed_fixture_shape(doc):
    def value(v):
        if type(v) is str:
            return v if v.startswith('${') or (v.startswith('"') and v.endswith('"')) else json.dumps(v)
        if type(v) is list:return [value(x) for x in v]
        if type(v) is dict:return {json.dumps(k):value(x) for k,x in v.items()}
        return v
    def attrs(d):
        out={'__is_block__':True}
        for k,v in d.items():
            if k in ('ingress','egress','route') and type(v) is list:out[k]=[attrs(x) for x in v]
            elif k=='type' and v=='string':out[k]='string'
            elif k=='providers':out[k]={n: 'aws' if x=='${aws}' else x for n,x in v.items()}
            else:out[k]=value(v)
        return out
    out={}
    for kind,blocks in doc.items():
        rows=[]
        for block in blocks:
            if kind=='terraform':rows.append({'required_providers':[{'aws':value(block['required_providers'][0]['aws']),'__is_block__':True}],'__is_block__':True})
            elif kind in ('resource','data'):
                for t,names in block.items():
                    for n,body in names.items():rows.append({json.dumps(t):{json.dumps(n):attrs(body)}})
            else:
                for n,body in block.items():rows.append({json.dumps(n):attrs(body)})
        out[kind]=rows
    return out

@pytest.mark.parametrize('depth',[0,1,2])
@pytest.mark.parametrize('fault',[None,'wrong_selector','sensitive_plan'])
def test_diagnostic_parser_shape(monkeypatch,depth,fault):
    h,d,s,body,row,decl=inputs(alias=False)
    body['id']='${var.selector}';decl['expressions']['id']={'references':['var.selector']}
    ident=row['values']['id'];v='wrong' if fault=='wrong_selector' else ident
    h['variable']=[{'selector':{'type':'string','default':v}}];prefix=''
    if depth:
        child=copy.deepcopy(h);child.pop('provider');root={k:copy.deepcopy(h[k]) for k in ('provider','terraform')}
        root['module']=[{'net':{'source':'./net','providers':{'aws':'${aws}'}}}]
        n=nest(d,lambda r:True);files={'main.tf':root,'net/main.tf':child};prefix='module.net.'
        call=d['configuration']['root_module']['module_calls']['net']
        if depth==2:
            files['net/main.tf']={'terraform':copy.deepcopy(h['terraform']),'module':[{'inner':{'source':'./inner','providers':{'aws':'${aws}'}}}]}
            files['net/inner/main.tf']=child
            nest(d,lambda r:True,name='inner',parent=n,source='./inner');call=n[0]['module_calls']['inner'];prefix+='module.inner.'
        call['module']['variables']={'selector':{'default':v}}
    else:
        files={'main.tf':h};d['variables']={'selector':{'value':v}};d['configuration']['root_module']['variables']={'selector':{'default':v}}
    if fault=='sensitive_plan':next(c for c in d['resource_changes'] if c['mode']=='data')['change']['after_sensitive']={'id':True}
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        for k,doc in files.items():z.writestr(k,json.dumps(_observed_fixture_shape(doc)))
    entries=[{'name':'project.zip','content_base64':base64.b64encode(buf.getvalue()).decode()}]
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));raw=json.dumps(d).encode()
    hs=load_snapshot(entries,root='.');ps=load_plan(raw);before=copy.deepcopy((hs,ps,entries,d,s))
    result=integrated_comparison(hs,ps,entries,raw,s,root='.',session=request_data(source_resource=prefix+'aws_instance.a',destination_resource=prefix+'aws_instance.b'))
    out=result['supplied_hcl_data_projection']
    assert (hs,ps,entries,d,s)==before and hs[2]['analysis_restricted']
    assert not out['session_admission_changed'] and not out['live_observation']
    if fault:assert out['status']=='RESTRICTED' and 'direct_session' not in out
    else:
        assert out['status']=='SUPPLIED_STATIC_RELATIONS_MATCH',out
        assert out['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT',out
        assert out['direct_session']['hcl']['prediction']=='REACHABLE'
