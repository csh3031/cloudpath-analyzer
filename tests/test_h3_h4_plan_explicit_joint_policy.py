"""Candidate-pair evaluation of already certified explicit Plan policies."""

from copy import deepcopy
import json

import pytest

from backend.iac.plan_adapter import load_plan
from backend.iac.prediction_plan_policy import evaluate_plan_joint_policy
from test_h2g_integrated_f import add, complete_fixture, setv, standalone, standalone_acl, sync
from test_h3_h4_plan_hypothesis import DESTINATION, SOURCE
from test_h3_h4_plan_joint_policy import query
from test_plan_session import change, get, raw


MODERN_INGRESS = 'aws_vpc_security_group_ingress_rule.b_ingress_0'
SOURCE_EGRESS_ACL = 'aws_network_acl_rule.a_egress_0'
TOTAL_PAIRS = 251**2


def explicit_fixture(style='modern', *, acl=True):
    doc = complete_fixture()
    if style:
        standalone(doc, style)
    if acl:
        standalone_acl(doc, association=True)
    for endpoint in (SOURCE, DESTINATION):
        values = get(doc, endpoint)
        values.pop('private_ip')
        change(doc, endpoint).update(actions=['create'], before=None,
                                     after=deepcopy(values), after_unknown={'private_ip': True})
    return doc


def evaluate(doc, **overrides):
    original_doc = deepcopy(doc)
    plan = raw(doc)
    loaded = load_plan(plan)
    original_loaded = deepcopy(loaded)
    result = evaluate_plan_joint_policy(loaded, query(loaded[1], **overrides), plan_raw=plan)
    assert doc == original_doc and loaded == original_loaded
    assert '10.0.' not in json.dumps(result)
    return result


@pytest.mark.parametrize(('style', 'acl'), [('modern', True), ('legacy', True), ('modern', False),
                                                   ('legacy', False), (None, True)])
def test_standalone_forms(style, acl):
    result = evaluate(explicit_fixture(style, acl=acl))
    assert result['policy_source'] == 'TERRAFORM_PLAN_ATTACHED_EXPLICIT_POLICIES'
    assert result['attachment_status'] == 'CERTIFIED_PLAN_RELATIONSHIPS'
    assert result['round_trip']['counts'] == dict(ALLOW=TOTAL_PAIRS, DENY=0, UNKNOWN=0)
    assert result['allocation_status'] == 'NOT_VERIFIED'
    assert result['connectivity_status'] == 'NOT_EVALUATED'


@pytest.mark.parametrize(('peer', 'allowed'), [('sg-a', TOTAL_PAIRS), ('sg-b', 0)])
def test_group_peer_uses_actual_plan_membership(peer, allowed):
    doc = explicit_fixture()
    values = get(doc, MODERN_INGRESS)
    values.pop('cidr_ipv4')
    values['referenced_security_group_id'] = peer
    sync(doc, MODERN_INGRESS)
    assert evaluate(doc)['round_trip']['counts'] == dict(ALLOW=allowed, DENY=TOTAL_PAIRS-allowed, UNKNOWN=0)


def test_explicit_rule_cidr_and_optional_empty_peer_fields():
    doc = explicit_fixture()
    values = get(doc, MODERN_INGRESS)
    values.update(cidr_ipv4='10.0.1.8/30', cidr_ipv6=None, prefix_list_id=None)
    sync(doc, MODERN_INGRESS)
    assert evaluate(doc)['round_trip']['counts'] == dict(ALLOW=4*251, DENY=247*251, UNKNOWN=0)


def test_earlier_acl_deny_precedes_allow_and_reply_checks_original_source_port():
    doc = explicit_fixture()
    blocked = dict(get(doc, SOURCE_EGRESS_ACL), rule_number=1, rule_action='deny',
                   cidr_block='10.0.2.8/30')
    add(doc, 'aws_network_acl_rule', 'deny_destination_range', blocked)
    assert evaluate(doc)['round_trip']['counts'] == dict(ALLOW=247*251, DENY=4*251, UNKNOWN=0)
    assert evaluate(doc, source_port=49153)['round_trip']['counts'] == dict(
        ALLOW=0, DENY=TOTAL_PAIRS, UNKNOWN=0)


@pytest.mark.parametrize('fault', ['masked_rule', 'sensitive_rule', 'missing_after', 'missing_mask',
                                   'mixed_sg', 'mixed_acl', 'different_vpc_peer', 'route',
                                   'unmodeled_field', 'conflicting_after', 'uncovered_direction'])
def test_unverified_explicit_evidence_keeps_result_unknown(fault):
    doc = explicit_fixture()
    changed = change(doc, MODERN_INGRESS)
    if fault == 'masked_rule':
        changed['after_unknown']['cidr_ipv4'] = True
    elif fault == 'sensitive_rule':
        changed['after_sensitive']['cidr_ipv4'] = True
    elif fault == 'missing_after':
        changed.pop('after')
    elif fault == 'missing_mask':
        changed.pop('after_unknown')
    elif fault == 'mixed_sg':
        setv(doc, 'aws_security_group.b', 'ingress', [])
    elif fault == 'mixed_acl':
        setv(doc, 'aws_network_acl.b', 'subnet_ids', ['subnet-b'])
    elif fault == 'different_vpc_peer':
        add(doc, 'aws_vpc', 'other', dict(id='vpc-other', cidr_block='172.16.0.0/16'))
        add(doc, 'aws_security_group', 'other', dict(id='sg-other', vpc_id='vpc-other', ingress=[], egress=[]))
        values = get(doc, MODERN_INGRESS)
        values.pop('cidr_ipv4')
        values['referenced_security_group_id'] = 'sg-other'
        sync(doc, MODERN_INGRESS)
    elif fault == 'route':
        get(doc, 'aws_route_table.main')['route'].append(dict(cidr_block='10.0.2.0/24', gateway_id='local'))
        sync(doc, 'aws_route_table.main')
    elif fault == 'unmodeled_field':
        setv(doc, MODERN_INGRESS, 'unrecognized_policy_field', 'unknown-permission')
    elif fault == 'conflicting_after':
        changed['after']['cidr_ipv4'] = '10.0.1.8/30'
    else:
        setv(doc, SOURCE_EGRESS_ACL, 'egress', False)
    result = evaluate(doc)
    assert result['reason'] == 'PLAN_POLICY_NOT_CERTIFIED'
    assert result['round_trip'] is None and result['attachment_status'] == 'NOT_VERIFIED'
    assert 'unknown-permission' not in json.dumps(result)


def test_original_plan_binding_and_approval():
    plan = raw(explicit_fixture())
    loaded = load_plan(plan)
    with pytest.raises(ValueError, match='does not match the original'):
        evaluate_plan_joint_policy(loaded, query(loaded[1]), plan_raw=plan+b'\n')
    with pytest.raises(ValueError, match='approval'):
        evaluate_plan_joint_policy(loaded, query(loaded[1], approved=False), plan_raw=plan)
