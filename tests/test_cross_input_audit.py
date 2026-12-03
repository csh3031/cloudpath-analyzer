import copy
import json
import pytest
from backend.iac.cross_input_audit import compare_snapshots, HCL, PLAN
from backend.iac.common_model import project_common_model
from test_iac_common_model import r
from test_iac_integration_clearance import pair
from test_plan_session import fixture, change


def snap(rs, source, masks=None):
    provenance=[{'resource':x.id,'attributes':{k:'PLANNED_VALUE' for k in x.attributes}} for x in rs] if source==PLAN else []
    for row in provenance:
        row['attributes'].update((masks or {}).get(row['resource'],{}))
    return rs,'test',{'analysis_restricted':False,'iac_common_model':project_common_model(rs,source=source,provenance=provenance),'plan_attribute_status':provenance}


def inline(**kw):
    return r('aws_security_group.a',ingress=[dict(protocol='tcp',from_port=443,to_port=443,**kw)])


def modern(**kw):
    return r('aws_vpc_security_group_ingress_rule.a',security_group_id='${aws_security_group.a.id}',ip_protocol='tcp',from_port=443,to_port=443,**kw)


def check(a,b,masks=None):
    left,right=snap(a,HCL),snap(b,PLAN,masks)
    before=copy.deepcopy((left,right)); result=compare_snapshots(left,right)
    assert (left,right)==before
    assert result['source_authenticity']=='NOT_VERIFIED' and result['effective_policy_equivalence']=='NOT_EVALUATED'
    assert result['connectivity']=='NOT_EVALUATED'
    return next(x['status'] for x in result['sg_declarations'] if x['address']=='aws_security_group.a' and x['direction']=='ingress')


@pytest.mark.parametrize('left,right',[
    ({'cidr_blocks':['10.1.0.0/16']},{'cidr_ipv4':'10.1.0.0/16'}),
    ({'ipv6_cidr_blocks':['2001:db8::/32']},{'cidr_ipv6':'2001:db8::/32'}),
    ({'self':True},{'referenced_security_group_id':'${aws_security_group.a.id}'}),
    ({'security_groups':['${aws_security_group.b.id}']},{'referenced_security_group_id':'${aws_security_group.b.id}'}),
])
def test_inline_modern_declared_parity(left,right):
    extra=[r('aws_security_group.b')]
    assert check([inline(**left),*extra],[r('aws_security_group.a'),modern(**right),*extra])=='SAME_DECLARED_ATOMS'


def test_legacy_modern():
    legacy=r('aws_security_group_rule.a',type='ingress',protocol=6,from_port=443,to_port=443,cidr_blocks=['10.1.0.0/16'],security_group_id='${aws_security_group.a.id}')
    g=r('aws_security_group.a')
    assert check([g,legacy],[g,modern(cidr_ipv4='10.1.0.0/16')])=='SAME_DECLARED_ATOMS'


@pytest.mark.parametrize('peer,status',[
    ({'cidr_ipv4':'10.2.0.0/16'},'DIFFERENT_DECLARED_ATOMS'),
    ({'cidr_ipv4':'10.1.0.1/16'},'NOT_COMPARABLE'),
    ({'cidr_ipv4':'2001:db8::/32'},'NOT_COMPARABLE'),
    ({'prefix_list_id':'pl-unknown'},'NOT_COMPARABLE'),
    ({'referenced_security_group_id':'${aws_security_group.missing.id}'},'NOT_COMPARABLE'),
    ({'cidr_ipv4':'10.1.0.0/16','cidr_ipv6':'2001:db8::/32'},'NOT_COMPARABLE'),
])
def test_peer_limits(peer,status):
    assert check([inline(cidr_blocks=['10.1.0.0/16'])],[r('aws_security_group.a'),modern(**peer)])==status


@pytest.mark.parametrize('field',['cidr_ipv4','security_group_id','from_port'])
def test_masked_rule(field):
    assert check([inline(cidr_blocks=['10.1.0.0/16'])],[r('aws_security_group.a'),modern(cidr_ipv4='10.1.0.0/16')],{'aws_vpc_security_group_ingress_rule.a':{field:'SENSITIVE'}})=='NOT_COMPARABLE'


def test_mixed_ownership_is_not_comparable():
    g=inline(cidr_blocks=['10.1.0.0/16'])
    assert check([g],[g,modern(cidr_ipv4='10.1.0.0/16')])=='NOT_COMPARABLE'


def test_missing_inline_not_empty():
    assert check([r('aws_security_group.a',ingress=[])],[r('aws_security_group.a')])=='NOT_COMPARABLE'


def test_actual_adapter_comparison(monkeypatch):
    h,p=pair(monkeypatch)
    result=compare_snapshots(h,p)
    assert any(x['status']=='SAME_TARGETS' for x in result['relationships'])
    assert any(x['status']=='SAME_DECLARED_ATOMS' for x in result['sg_declarations'])
    text=json.dumps(result)
    assert 'vpc-demo' not in text and '10.0.' not in text
    assert not result['hcl_only'] and not result['plan_only']


def test_actual_adapter_mask(monkeypatch):
    d=fixture(); change(d,'aws_security_group.a')['after_unknown']={'ingress':True}
    h,p=pair(monkeypatch,d); result=compare_snapshots(h,p)
    assert result['plan_restricted']
    assert next(x['status'] for x in result['sg_declarations'] if x['address']=='aws_security_group.a' and x['direction']=='ingress')=='NOT_COMPARABLE'


def test_wrong_source(monkeypatch):
    h,p=pair(monkeypatch)
    with pytest.raises(ValueError): compare_snapshots(p,h)


def test_cli_input_limit(tmp_path):
    from scripts.compare_terraform_inputs import _entry
    f=tmp_path/'x.tf'; f.write_bytes(b'abcd')
    assert _entry(f,4)[1]==4
    with pytest.raises(ValueError): _entry(f,3)


def test_cli_comparison_uses_loaders(tmp_path,monkeypatch,capsys):
    from scripts import compare_terraform_inputs as cli
    h,p=pair(monkeypatch); calls=[]
    def loader(entries,**kwargs):
        calls.append((entries,kwargs)); return h if len(calls)==1 else p
    monkeypatch.setattr(cli,'load_snapshot',loader)
    a=tmp_path/'main.tf'; b=tmp_path/'plan.json'; a.write_text('fixture'); b.write_text('{}')
    assert cli.main(['--hcl',str(a),'--plan',str(b)])==0
    assert len(calls)==2 and json.loads(capsys.readouterr().out)['source_authenticity']=='NOT_VERIFIED'
