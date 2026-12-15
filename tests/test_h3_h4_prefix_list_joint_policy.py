"""Source-bound IPv4 prefix list predicates in the shared candidate-pair engine."""

from copy import deepcopy
import json

import pytest

from backend.iac.plan_adapter import PREFIX_JOINT_SCOPE, load_plan
from backend.iac.plan_hypothesis import project_plan_addresses
from backend.iac.prediction_plan_policy import evaluate_hcl_joint_policy, evaluate_plan_joint_policy
from backend.iac.session_projection import prepare_session_resources
from backend.iac.upload_snapshot import load_snapshot
from test_h2g_integrated_f import add, setv, sync
from test_h3_h4_hcl_joint_policy import LEGACY, MODERN, SG_B, entry, hcl
from test_h3_h4_plan_explicit_joint_policy import MODERN_INGRESS, explicit_fixture
from test_h3_h4_plan_joint_policy import query
from test_plan_session import change, get, raw


CIDR = '10.0.1.8/30'
TOTAL = 251**2
LIST_ADDRESS = 'aws_ec2_managed_prefix_list.allowed'
ENTRY_ADDRESS = 'aws_ec2_managed_prefix_list_entry.allowed'
REF = LIST_ADDRESS+'.id'


def hcl_fixture(form='inline', *, standalone=False):
    formats = {
        'inline':(SG_B, 'cidr_blocks = ["10.0.1.0/24"]', f'prefix_list_ids = [{REF}]'),
        'legacy':(LEGACY, f'cidr_blocks = ["{CIDR}"]', f'prefix_list_ids = [{REF}]'),
        'modern':(MODERN, f'cidr_ipv4 = "{CIDR}"', f'prefix_list_id = {REF}'),
    }
    rule, old_peer, peer = formats[form]
    text = hcl().replace(SG_B,rule.replace(old_peer,peer))
    text += '''\nresource "aws_ec2_managed_prefix_list" "allowed" {
        name = "private-rule-label"
        address_family = "IPv4"
        max_entries = 4
    '''
    if not standalone:
        text += f'entry {{ cidr = "{CIDR}" }}\n'
    text += '}\n'
    if standalone:
        text += f'''resource "aws_ec2_managed_prefix_list_entry" "allowed" {{
            prefix_list_id = {REF}
            cidr = "{CIDR}"
        }}\n'''
    return text


def plan_fixture(form='inline', *, standalone=False):
    doc = explicit_fixture(None if form=='inline' else form,acl=False)
    attrs = dict(id='pl-local',address_family='IPv4',max_entries=4)
    if not standalone:
        attrs['entry'] = [{'cidr':CIDR,'description':'private-rule-label'}]
    add(doc,'aws_ec2_managed_prefix_list','allowed',attrs)
    if standalone:
        add(doc,'aws_ec2_managed_prefix_list_entry','allowed',dict(prefix_list_id='pl-local',cidr=CIDR))
    if form == 'inline':
        owner = 'aws_security_group.b'
        rule = get(doc,owner)['ingress'][0]
    elif form == 'legacy':
        owner = 'aws_security_group_rule.b_ingress_0'
        rule = get(doc,owner)
    else:
        owner = MODERN_INGRESS
        rule = get(doc,owner)
    old = 'cidr_ipv4' if form=='modern' else 'cidr_blocks'
    rule.pop(old)
    rule['prefix_list_id' if form=='modern' else 'prefix_list_ids'] = 'pl-local' if form=='modern' else ['pl-local']
    sync(doc,owner)
    return doc


def evaluate(source, fixture, **overrides):
    if source == 'hcl':
        loaded = load_snapshot([entry(fixture)])
        before = deepcopy(loaded)
        result = evaluate_hcl_joint_policy(loaded,query(loaded[1],**overrides))
    else:
        plan = raw(fixture)
        loaded = load_plan(plan)
        assert loaded[2]['analysis_restricted'] and loaded[2]['plan_session_scope']=='TOPOLOGY_ONLY'
        before = deepcopy(loaded)
        result = evaluate_plan_joint_policy(loaded,query(loaded[1],**overrides),plan_raw=plan)
    assert loaded == before
    assert not any(value in json.dumps(result) for value in (CIDR,'pl-local','private-rule-label'))
    return result


@pytest.mark.parametrize('source',['hcl','plan'])
@pytest.mark.parametrize('form',['inline','legacy','modern'])
@pytest.mark.parametrize('standalone',[False,True])
def test_narrow_prefix_list(source,form,standalone):
    fixture = (hcl_fixture if source=='hcl' else plan_fixture)(form,standalone=standalone)
    result = evaluate(source,fixture)
    assert result['status']=='CONDITIONAL_PAIR_ENVELOPE'
    assert result['round_trip']['counts']==dict(ALLOW=4*251,DENY=TOTAL-4*251,UNKNOWN=0)
    assert result['connectivity_status']=='NOT_EVALUATED'
    blocked = evaluate(source,fixture,source_port=49153)
    assert blocked['round_trip']['counts']==dict(ALLOW=0,DENY=TOTAL,UNKNOWN=0)


@pytest.mark.parametrize('source',['hcl','plan'])
def test_explicit_empty_list_and_existing_cidr_allow_preserve_union(source):
    if source == 'plan':
        fixture = plan_fixture()
        setv(fixture,LIST_ADDRESS,'entry',[])
        get(fixture,'aws_security_group.b')['ingress'][0]['cidr_blocks'] = [CIDR]
        sync(fixture,'aws_security_group.b')
    else:
        fixture = hcl_fixture().replace(f'entry {{ cidr = "{CIDR}" }}', 'entry = []')
        fixture = fixture.replace(f'prefix_list_ids = [{REF}]',
                                  f'prefix_list_ids = [{REF}]\n    cidr_blocks = ["{CIDR}"]')
    result = evaluate(source,fixture)
    assert result['round_trip']['counts']==dict(ALLOW=4*251,DENY=TOTAL-4*251,UNKNOWN=0)


@pytest.mark.parametrize('source',['hcl','plan'])
def test_explicit_empty_list_is_known_deny(source):
    if source == 'plan':
        fixture = plan_fixture('modern')
        setv(fixture,LIST_ADDRESS,'entry',[])
    else:
        fixture = hcl_fixture('modern').replace(f'entry {{ cidr = "{CIDR}" }}','entry = []')
    assert evaluate(source,fixture)['round_trip']['counts']==dict(ALLOW=0,DENY=TOTAL,UNKNOWN=0)


def test_special_plan_evidence_cannot_enter_ordinary_session_engine():
    plan = raw(plan_fixture('modern'))
    _, identity, snapshot = load_plan(plan)
    assert snapshot['plan_session_scope']=='TOPOLOGY_ONLY'
    choices = {'aws_instance.a':'10.0.1.8','aws_instance.b':'10.0.2.8'}
    assert project_plan_addresses(plan,identity,choices) is None
    projected, effective = project_plan_addresses(plan,identity,choices,joint_prefix_lists=True)
    assert effective['plan_session_scope'] == PREFIX_JOINT_SCOPE
    with pytest.raises(ValueError,match='scope not admitted'):
        prepare_session_resources(projected,effective)


@pytest.mark.parametrize('fault',['missing','external','literal','mixed','duplicate','invalid_cidr',
                                  'capacity','ipv6','modern_mixed','legacy_mixed','route_ref'])
def test_hcl_unsupported_prefix_evidence_remains_unknown(fault):
    text = hcl_fixture('legacy' if fault=='legacy_mixed' else 'modern')
    if fault == 'missing':
        text = text.replace(f'entry {{ cidr = "{CIDR}" }}','')
    elif fault == 'external':
        text = text.replace(f'prefix_list_id = {REF}','prefix_list_id = "pl-outside"')
    elif fault == 'literal':
        text = text.replace(f'prefix_list_id = {REF}',f'prefix_list_id = "{REF}"')
    elif fault == 'mixed':
        text += f'\nresource "aws_ec2_managed_prefix_list_entry" "other" {{\n prefix_list_id = {REF}\n cidr = "10.0.1.20/30"\n}}'
    elif fault == 'duplicate':
        text = text.replace(f'entry {{ cidr = "{CIDR}" }}',f'entry {{ cidr = "{CIDR}" }}\nentry {{ cidr = "{CIDR}" }}')
    elif fault == 'invalid_cidr':
        text = text.replace(CIDR,'10.0.1.9/30')
    elif fault == 'capacity':
        text = text.replace('max_entries = 4','max_entries = true')
    elif fault == 'ipv6':
        text = text.replace('address_family = "IPv4"','address_family = "IPv6"').replace(CIDR,'2001:db8::/32')
    elif fault == 'modern_mixed':
        text = text.replace(f'prefix_list_id = {REF}',f'prefix_list_id = {REF}\n cidr_ipv4 = "{CIDR}"')
    elif fault == 'legacy_mixed':
        text = text.replace(f'prefix_list_ids = [{REF}]',f'prefix_list_ids = [{REF}]\n cidr_blocks = ["{CIDR}"]')
    else:
        text = text.replace('resource "aws_route_table" "main" {',
                            f'resource "aws_route_table" "main" {{\nroute {{\n destination_prefix_list_id = {REF}\n gateway_id = "local"\n}}')
    result = evaluate('hcl',text)
    assert result['reason']=='HCL_POLICY_NOT_CERTIFIED' and result['round_trip'] is None


@pytest.mark.parametrize('fault',['masked_cidr','unknown_owner','missing_mask','missing_after','drift',
                                  'unresolved_owner','mixed','wrong_type','masked_rule','route_ref','modern_mixed'])
def test_plan_unavailable_prefix_evidence_remains_unknown(fault):
    doc = plan_fixture('modern',standalone=fault!='modern_mixed')
    if fault == 'masked_cidr':
        change(doc,ENTRY_ADDRESS)['after_sensitive']['cidr'] = True
    elif fault == 'unknown_owner':
        change(doc,ENTRY_ADDRESS)['after_unknown']['prefix_list_id'] = True
    elif fault == 'missing_mask':
        change(doc,LIST_ADDRESS).pop('after_unknown')
    elif fault == 'missing_after':
        change(doc,ENTRY_ADDRESS).pop('after')
    elif fault == 'drift':
        change(doc,ENTRY_ADDRESS)['after']['cidr'] = '10.0.1.16/30'
    elif fault == 'unresolved_owner':
        setv(doc,ENTRY_ADDRESS,'prefix_list_id','pl-outside')
    elif fault == 'mixed':
        setv(doc,LIST_ADDRESS,'entry',[{'cidr':CIDR}])
    elif fault == 'wrong_type':
        setv(doc,MODERN_INGRESS,'prefix_list_id','sg-a')
    elif fault == 'masked_rule':
        change(doc,MODERN_INGRESS)['after_sensitive']['prefix_list_id'] = True
    elif fault == 'route_ref':
        routes = get(doc,'aws_route_table.main')['route']
        setv(doc,'aws_route_table.main','route',[*routes, {'destination_prefix_list_id':'pl-local','gateway_id':'local'}])
    else:
        setv(doc,MODERN_INGRESS,'cidr_ipv4',CIDR)
    result = evaluate('plan',doc)
    assert result['reason']=='PLAN_POLICY_NOT_CERTIFIED' and result['round_trip'] is None
