"""H2e cross-adapter contracts, not official Terraform or live AWS evidence."""
import copy
import json
import pytest
from backend.iac.plan_adapter import load_plan
from backend.iac.common_policy import compare_inline
from scripts.serve_cloudpath import AnalysisApp
from test_plan_session import fixture, get, change, raw
from test_upload_snapshot import _h2c_snapshot
from test_web_analysis import payload
from test_iac_common_model import row

H = 'TERRAFORM_HCL'
P = 'TERRAFORM_PLAN_JSON'


def pair(monkeypatch, plan=None, *, implicit_hcl_local=False):
    d = fixture() if plan is None else plan
    # A parser-shaped equivalent declaration. No provider execution or ID guessing.
    original = fixture()['planned_values']['root_module']['resources']
    ids = {r['values']['id']: '${'+r['address']+'.id}' for r in original}
    def symbolic(v):
        if isinstance(v, dict): return {k: symbolic(x) for k,x in v.items()}
        if isinstance(v, list): return [symbolic(x) for x in v]
        return ids.get(v,v) if isinstance(v,str) else v
    doc = {'resource': [{r['type']:{r['name']:symbolic({k:v for k,v in r['values'].items() if k!='id'})}} for r in original]}
    if implicit_hcl_local:
        # HCL normally omits the AWS-created local route; Plan contains it.
        next(x['aws_route_table']['main'] for x in doc['resource'] if 'aws_route_table' in x).pop('route')
    h = _h2c_snapshot(doc, monkeypatch)
    before = copy.deepcopy(d)
    p = load_plan(raw(d))
    assert d == before
    return h,p


@pytest.mark.parametrize('address,field', [('aws_subnet.a','vpc_id'),('aws_instance.a','subnet_id'),('aws_instance.b','vpc_security_group_ids'),('aws_network_acl.a','subnet_ids'),('aws_route_table_association.b','route_table_id')])
def test_relationship_parity(monkeypatch,address,field):
    h,p = pair(monkeypatch)
    a,b = [next(x for x in row(t[2]['iac_common_model'],address)['relationships'] if x['field']==field) for t in (h,p)]
    assert a['targets']==b['targets'] and a['targets']
    assert (a['evidence'],b['evidence'])==('EXACT_HCL_DECLARATION_LINK','RESOLVED_PLAN_ID_LINK')


@pytest.mark.parametrize('address,field', [('aws_security_group.a','ingress'),('aws_security_group.b','egress'),('aws_network_acl.a','ingress'),('aws_network_acl.b','egress'),('aws_route_table.main','route')])
def test_inline_parity(monkeypatch,address,field):
    h,p=pair(monkeypatch)
    a,b=[next(r for r in t[0] if r.id==address) for t in (h,p)]
    assert compare_inline(a,b,field,left_source=H,right_source=P,right_states={field:'PLANNED_VALUE'})=='SAME_NORMALIZED_RULES'
    for t in (h,p):
        m=t[2]['iac_common_model']; assert m['policy_equivalence']=='NOT_EVALUATED'
        assert row(m,address)['inline_policy_projection'][field]=='NORMALIZED_INLINE_SUBSET'


@pytest.mark.parametrize('kw,expected,blocker',[({},'REACHABLE',None),({'destination_port':5432},'BLOCKED','REQ04'),({'source_port':49153},'BLOCKED','RET02'),({'complete_routing_config':False},'UNKNOWN',None)])
def test_session_parity(monkeypatch,kw,expected,blocker):
    for t in pair(monkeypatch, implicit_hcl_local=True):
        app=AnalysisApp(*t); assert not app.snapshot['analysis_restricted'],app.snapshot
        result=app.analyze(payload(app,**kw))
        assert (result['predicted_connectivity'],result['first_blocker_step'])==(expected,blocker)
        assert app.context()['snapshot']['iac_common_model']['connectivity_status']=='NOT_EVALUATED'


@pytest.mark.parametrize('mask,field,address',[('after_unknown','ingress','aws_security_group.b'),('after_sensitive','egress','aws_network_acl.a'),('after_unknown','route','aws_route_table.main')])
def test_policy_mask_restricts(monkeypatch,mask,field,address):
    d=fixture();change(d,address)[mask]={field:True};h,p=pair(monkeypatch,d)
    m=p[2]['iac_common_model'];assert p[2]['analysis_restricted']
    assert row(m,address)['inline_policy_projection'][field]=='VALUE_UNAVAILABLE'
    assert row(h[2]['iac_common_model'],address)['inline_policy_projection'][field]=='NORMALIZED_INLINE_SUBSET'
    assert m['connectivity_status']==m['policy_equivalence']=='NOT_EVALUATED'


def test_constraint_is_not_allocation_or_path(monkeypatch):
    d=fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True};_,p=pair(monkeypatch,d)
    m=p[2]['iac_common_model']; c=m['address_constraints'];assert len(c)==1
    assert c[0]['resource']=='aws_instance.a' and c[0]['cidr_envelope']=='10.0.1.0/24'
    assert c[0]['allocation_status']==c[0]['connectivity_status']=='NOT_EVALUATED'
    assert p[2]['analysis_restricted']


def test_unresolved_membership_never_becomes_constraint(monkeypatch):
    d=fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True,'subnet_id':True}
    cfg=next(c for c in d['configuration']['root_module']['resources'] if c['address']=='aws_instance.a')
    cfg['expressions']={'subnet_id':{'references':['aws_subnet.a.id']}}
    _,p=pair(monkeypatch,d); m=p[2]['iac_common_model']
    assert m['address_constraints']==[] and p[2]['analysis_restricted']
    assert next(x for x in row(m,'aws_instance.a')['relationships'] if x['field']=='subnet_id')['targets']==[]


def test_no_native_ids_in_projection(monkeypatch):
    for t in pair(monkeypatch):
        m=t[2]['iac_common_model'];text=json.dumps(m)
        assert all(s not in text for s in ('vpc-demo','sg-a','rtb-demo','subnet-a','10.0.1.10','10.0.2.20'))
        assert m['connectivity_status']=='NOT_EVALUATED'


def test_explicit_hcl_local_route_remains_conservative(monkeypatch):
    h,p=pair(monkeypatch)
    a,b=AnalysisApp(*h),AnalysisApp(*p)
    x,y=a.analyze(payload(a)),b.analyze(payload(b))
    # Current HCL evaluator treats declared plus implicit local as ambiguous.
    # Plan adapter strips the recognized provider-generated local route for analysis.
    # This is a known parity gap; do not relax the gate during clearance.
    assert x['predicted_connectivity']=='UNKNOWN'
    assert x['forwarding']['route_lookup']['status']=='UNKNOWN'
    assert y['predicted_connectivity']=='REACHABLE'
