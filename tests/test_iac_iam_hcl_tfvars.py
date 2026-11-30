"""Explicit root tfvars inputs are candidates, never deployment evidence."""
import copy
import json
import pytest
from backend.iac.iam_hcl_policy import (evaluate_hcl_iam_policy, evaluate_hcl_iam_policy_files,
    compose_hcl_iam_policies, compose_hcl_iam_policy_files, _selected_tfvars)
from test_iac_iam_hcl_policy import A, EXPR, J, docs
from test_iac_iam_hcl_composition import P, B, SEL, REQ, composition, input_docs

@pytest.mark.parametrize('value,expected', [('"Allow"','ALLOW_CANDIDATE'), ('"Deny"','EXPLICIT_DENY'), (True,'UNKNOWN'), (42,'UNKNOWN'), ('${local.effect}','UNKNOWN'), ('"${var.effect}"','UNKNOWN'), (None,'UNKNOWN')])
def test_explicit_override(value,expected):
    d=input_docs(); ov={'effect':value}; before=copy.deepcopy((d,ov))
    r=evaluate_hcl_iam_policy(d,A,REQ,resolve_inputs=True,overrides=ov)
    assert r['document_match_status']==expected
    assert r['input_resolution_scope']=='EXPLICIT_ROOT_TFVARS_DEFAULTS_AND_LOCALS'
    assert (d,ov)==before
    assert r['authorization_status']=='UNKNOWN' and r['complete'] is False
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert 'Statement' not in repr(r)

@pytest.mark.parametrize('spec',[{'type':'${string}'}, {'type':'${string}','default':'"Allow"'}, {'type':'${string}','default':'"Deny"'}])
def test_override_without_default_or_precedence(spec):
    r=evaluate_hcl_iam_policy(input_docs(spec=spec),A,REQ,resolve_inputs=True,overrides={'effect':'"Deny"'})
    assert r['document_status']=='NORMALIZED_EXPLICIT_TFVARS_SCOPE_CANDIDATE'
    assert r['document_match_status']=='EXPLICIT_DENY'

@pytest.mark.parametrize('spec',[{'sensitive':True}, {'ephemeral':True}, {'validation':[]}, {'type':'${number}'}, {'default':'${local.effect}'}, {'nullable':'${true}'}])
def test_override_does_not_bypass_restrictions(spec):
    r=evaluate_hcl_iam_policy(input_docs(spec={'default':'"Allow"',**spec}),A,REQ,resolve_inputs=True,overrides={'effect':'"Deny"'})
    assert r['document_match_status']=='UNKNOWN'

@pytest.mark.parametrize('overrides',[[], 'file.tfvars', {'unknown':'PRIVATE_VALUE'}, {'effect':{'__is_block__':True},'unknown':0}, {'effect':list(range(129))}, {'effect': 'x'*200000}, {'effect':object()}, {1:'Deny'}])
def test_invalid_mapping(overrides):
    with pytest.raises(ValueError,match='Invalid explicit tfvars mapping') as e:
        evaluate_hcl_iam_policy(input_docs(),A,REQ,resolve_inputs=True,overrides=overrides)
    assert 'PRIVATE_VALUE' not in str(e.value)

def test_explicit_empty_and_opt_in():
    r=evaluate_hcl_iam_policy(input_docs(),A,REQ,resolve_inputs=True,overrides={})
    assert r['document_match_status']=='ALLOW_CANDIDATE'
    with pytest.raises(ValueError):evaluate_hcl_iam_policy(input_docs(),A,REQ,overrides={'effect':'Deny'})

def test_local_override():
    d=input_docs(EXPR.replace('"Allow"','local.effect'),locals_={'effect':'${var.effect}'})
    r=evaluate_hcl_iam_policy(d,A,REQ,resolve_inputs=True,overrides={'effect':'"Deny"'})
    assert r['document_match_status']=='EXPLICIT_DENY'

@pytest.mark.parametrize('slot',['inline','managed','boundary'])
def test_composite_override(slot):
    from test_iac_iam_policy_evaluation import ALLOW
    d=composition(boundary=ALLOW)
    r=d[0]['resource']
    target={'inline':r[1]['aws_iam_role_policy']['inline'],'managed':r[2]['aws_iam_policy']['selected'],'boundary':r[2]['aws_iam_policy']['boundary']}[slot]
    target['policy']=EXPR.replace('"Allow"','var.effect')
    d.append({'variable':[{'effect':{'type':'${string}','default':'"Allow"'}}]})
    before=copy.deepcopy(d)
    x=compose_hcl_iam_policies(d,P,SEL,REQ,overrides={'effect':'"Deny"'})
    assert x['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert x['authorization_status']=='UNKNOWN' and d==before
    assert x['input_resolution_scope']=='EXPLICIT_ROOT_TFVARS_DEFAULTS_AND_LOCALS'

@pytest.mark.parametrize('raw',[b'',b'x'*262145,'path.tfvars',{},True])
def test_tfvars_bytes_limits(raw):
    with pytest.raises(ValueError,match='Invalid explicit tfvars size'):_selected_tfvars(raw,'identity')

def test_actual_tfvars_parser_and_binding():
    source=('variable "effect" {\n type=string\n default="Allow"\n}\nresource "aws_iam_policy" "selected" {\n policy = '+EXPR.replace('"Allow"','var.effect')[2:-1]+'\n}').encode()
    a=evaluate_hcl_iam_policy_files([source],A,REQ,tfvars_raw=b'effect="Allow"')
    b=evaluate_hcl_iam_policy_files([source],A,REQ,tfvars_raw=b'effect="Deny"')
    assert a['document_match_status']=='ALLOW_CANDIDATE' and b['document_match_status']=='EXPLICIT_DENY'
    assert a['input_identity']!=b['input_identity'] and a['input_identity'].startswith('sha256-hcl-iam-root-tfvars-v1:')

@pytest.mark.parametrize('raw',[b'effect = ',b'unknown = "PRIVATE_VALUE"',b'\xff'])
def test_actual_bad_tfvars(raw):
    source=b'variable "effect" { default="Allow" }'
    with pytest.raises(ValueError) as e:evaluate_hcl_iam_policy_files([source],A,REQ,tfvars_raw=raw)
    assert 'PRIVATE_VALUE' not in str(e.value)
