"""Supplied variable selector evidence; no external lookup or execution."""
import base64,copy,io,json,sys,zipfile
from types import SimpleNamespace
import pytest
from backend.iac.upload_snapshot import load_snapshot
from backend.iac.plan_adapter import load_plan
from backend.iac.integrated_declaration_evidence import integrated_comparison
from test_h2g_integrated_k import inputs,entry
from test_h2g_session_projection import request_data


def run(monkeypatch,kind,mode,source,fault=None):
    h,d,s,body,row,decl=inputs(kind,mode)
    value=row['values']['id'];name='selector';var={'type':'${string}'}
    if source=='default':var['default']='"'+value+'"'
    h['variable']=[{name:var}];body['id']='${var.selector}'
    d['variables']={name:{'value':value}};cfg={}
    if source=='default':cfg['default']=value
    d['configuration']['root_module']['variables']={name:cfg}
    decl['expressions']['id']={'references':['var.selector']}
    override={name:'"'+value+'"'} if source!='default' else None
    if fault=='plan_value':d['variables'][name]['value']='other'
    elif fault=='plan_missing':d.pop('variables')
    elif fault=='plan_mask':d['variables'][name]['sensitive']=True
    elif fault=='cfg_sensitive':cfg['sensitive']=True
    elif fault=='hcl_sensitive':var['sensitive']=True
    elif fault=='type':var['type']='number'
    elif fault=='extra':d['variables']['extra']={'value':'secret-not-output'}
    elif fault=='reference':decl['expressions']['id']={'references':['var.other']}
    elif fault=='validation':var['validation']=[{'condition':True}]
    elif fault=='override':override[name]='"different"'
    elif fault=='empty':override={}
    elif fault=='default_mismatch':cfg['default']='different'
    elif fault=='wrong_id':d['variables'][name]['value']='other';cfg['default']='other';var['default']='"other"'
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    opts={};entries=[entry(h)]
    if source=='zip':
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as z:
            z.writestr('net/main.tf',json.dumps(h));z.writestr('net/values.tfvars',json.dumps(override));z.writestr('other/main.tf','{}')
            if fault=='auto':z.writestr('net/terraform.tfvars','{}')
        opts={'root':'net','tfvars':'net/values.tfvars'};entries=[{'name':'project.zip','content_base64':base64.b64encode(buf.getvalue()).decode()}]
    elif override is not None:
        entries.append({'name':'values.tfvars','content_base64':base64.b64encode(json.dumps(override).encode()).decode()})
    raw=json.dumps(d).encode();hs=load_snapshot(entries,**opts);ps=load_plan(raw);before=copy.deepcopy((hs,ps,entries))
    out=integrated_comparison(hs,ps,entries,raw,s,**opts,session=request_data())['supplied_hcl_data_projection']
    assert (hs,ps,entries)==before and hs[2]['analysis_restricted']
    assert not out['session_admission_changed'] and not out['live_observation']
    assert 'secret-not-output' not in repr(out)
    assert out['status']==('RESTRICTED' if fault else 'SUPPLIED_STATIC_RELATIONS_MATCH'),out
    if not fault:
        assert out['corroborated_selector_variables']==1 and out['direct_session']['status']=='SAME_STATIC_SCENARIO_RESULT'
    else:assert 'direct_session' not in out and 'corroborated_selector_variables' not in out

@pytest.mark.parametrize('kind',['vpc','subnet','sg'])
@pytest.mark.parametrize('mode',['single','count','map'])
@pytest.mark.parametrize('source',['default','root','zip'])
def test_supplied_selector(monkeypatch,kind,mode,source):run(monkeypatch,kind,mode,source)

@pytest.mark.parametrize('fault',['plan_value','plan_missing','plan_mask','cfg_sensitive','hcl_sensitive','type','extra','reference','validation','default_mismatch','wrong_id'])
def test_invalid_default(monkeypatch,fault):run(monkeypatch,'subnet','single','default',fault)

@pytest.mark.parametrize('fault',['override','empty','auto'])
def test_invalid_zip(monkeypatch,fault):run(monkeypatch,'subnet','single','zip',fault)
