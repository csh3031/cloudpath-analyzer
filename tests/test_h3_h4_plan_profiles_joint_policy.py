"""Certified contextual, repeated and local-module Plan policy integration."""

from collections import Counter
from copy import deepcopy
from hashlib import sha256
from itertools import product
import json

import pytest

from backend.iac.path_workspace import analyze_workspace
from backend.iac.plan_adapter import load_plan
from backend.iac.plan_hypothesis import project_plan_addresses
from backend.iac.prediction_plan_policy import evaluate_plan_joint_policy
from backend.iac.prediction_session import evaluate_hypothetical_session
from scripts.serve_cloudpath import load_web_app
from test_h2g_integrated_e import complete_fixture
from test_h2g_integrated_f import add_data, explicit_context, setv, standalone, standalone_acl
from test_h2g_integrated_g import repeat
from test_h2g_integrated_i import fixture as module_fixture, repeated_module
from test_h2g_prediction_domain import req
from test_h2g_prediction_session import request as overlay
from test_h3_h4_plan_joint_policy import query
from test_h3_h4_workspace import file_entry, input_body
from test_plan_session import change, raw


TOTAL = 251**2
CONTEXT = 'DIRECT_KNOWN_IPV4_EXPLICIT_CONTEXT'
REPETITION = 'DIRECT_KNOWN_IPV4_EXPLICIT_REPETITION'
MODULES = 'DIRECT_KNOWN_IPV4_EXPLICIT_MODULES'


def _values(node):
    yield from node['resources']
    for child in node.get('child_modules', []):
        yield from _values(child)


def profile_fixture(profile, *, style='inline'):
    if profile == 'module':
        doc = module_fixture(style=style, depth=2, indexed=True)
    elif profile == 'module_data':
        doc = module_fixture(style=style, depth=2, data='subnet')
    elif profile.startswith('module_'):
        doc = repeated_module(profile.removeprefix('module_'), style)
    else:
        doc = complete_fixture()
        if style == 'legacy':
            standalone(doc, 'legacy')
        if style == 'modern':
            standalone(doc, 'modern')
            standalone_acl(doc, True)
        if profile in ('context', 'data'):
            explicit_context(doc, alias=True)
        if profile == 'data':
            add_data(doc, 'aws_vpc', 'aws_vpc.main', 'aws_subnet.a', 'vpc_id')
        if profile in ('count', 'map'):
            repeat(doc, profile)
    endpoints = {}
    for row in _values(doc['planned_values']['root_module']):
        if row['type'] != 'aws_instance' or row['mode'] != 'managed':
            continue
        values = row['values']
        endpoints[values['id']] = row['address']
        values.pop('private_ip')
        change(doc, row['address']).update(actions=['create'], before=None, after=deepcopy(values),
                                          after_unknown={'private_ip': True})
    return doc, endpoints['i-a'], endpoints['i-b']


def evaluate(doc, source, destination, **overrides):
    original = deepcopy(doc)
    plan = raw(doc)
    loaded = load_plan(plan)
    initial = deepcopy(loaded)
    request = query(loaded[1], source_domain=req(base_identity=loaded[1], resource=source, cidrs=[]),
                    destination_domain=req(base_identity=loaded[1], resource=destination, cidrs=[]), **overrides)
    result = evaluate_plan_joint_policy(loaded, request, plan_raw=plan)
    assert (doc, loaded) == (original, initial)
    assert '10.0.' not in json.dumps(result)
    return result


@pytest.mark.parametrize(('profile','style','scope'), [
    ('context','inline',CONTEXT), ('context','legacy',CONTEXT), ('data','modern',CONTEXT),
    ('count','inline',REPETITION), ('map','modern',REPETITION),
    ('module','modern',MODULES), ('module_data','legacy',MODULES),
    ('module_count','inline',MODULES), ('module_map','modern',MODULES),
])
def test_certified_profiles_preserve_request_and_response_semantics(profile, style, scope):
    doc, source, destination = profile_fixture(profile, style=style)
    # The ordinary Plan stays topology-only until private IPs are available.
    assert load_plan(raw(doc))[2]['analysis_restricted']
    result = evaluate(doc, source, destination)
    assert result['attachment_status'] == 'CERTIFIED_PLAN_RELATIONSHIPS'
    assert result['round_trip']['counts'] == dict(ALLOW=TOTAL, DENY=0, UNKNOWN=0)
    policy = 'INLINE' if style == 'inline' else 'EXPLICIT'
    assert result['policy_source'] == f'TERRAFORM_PLAN_ATTACHED_{policy}_POLICIES'
    plan = raw(doc)
    projected, snapshot = project_plan_addresses(plan, load_plan(plan)[1],
                                                {source:'10.0.1.8', destination:'10.0.2.8'})
    assert snapshot['plan_session_scope'] == scope
    assert any(r.id == source and r.attributes['private_ip'] == '10.0.1.8' for r in projected)
    blocked = evaluate(doc, source, destination, source_port=49153)
    assert blocked['request']['coverage'] == 'ALL'
    assert blocked['round_trip']['counts'] == dict(ALLOW=0, DENY=TOTAL, UNKNOWN=0)


def test_nested_standalone_cidr_mixed_without_reporting_candidate_addresses():
    doc, source, destination = profile_fixture('module_map', style='modern')
    setv(doc, 'aws_vpc_security_group_ingress_rule.b_ingress_0', 'cidr_ipv4', '10.0.1.8/30')
    result = evaluate(doc, source, destination)
    assert result['round_trip']['counts'] == dict(ALLOW=4*251, DENY=247*251, UNKNOWN=0)


@pytest.mark.parametrize('fault', [
    'provider_region', 'unverified_data', 'count_mismatch', 'map_index', 'remote_module',
    'module_scope', 'module_count_unknown', 'module_change', 'masked_endpoint',
    'malformed_endpoint_mask', 'declared_ip', 'deposed', 'move', 'unknown_rule', 'extra_route',
])
def test_uncertified_context_instance_or_policy_keeps_result_unknown(fault):
    profile = {'provider_region':'data', 'unverified_data':'data', 'count_mismatch':'count',
               'map_index':'map', 'module_count_unknown':'module_count', 'unknown_rule':'module_map',
               'extra_route':'module_map'}.get(fault, 'module_data')
    doc, source, destination = profile_fixture(profile, style='modern')
    cfg = doc['configuration']['root_module']
    changed = next(row for row in doc['resource_changes'] if row['address'] == source)
    section = changed['change']
    if fault == 'provider_region':
        doc['configuration']['provider_config']['aws']['expressions']['region']['constant_value'] = 'us-east-1'
    elif fault == 'unverified_data':
        doc['resource_changes'].remove(next(row for row in doc['resource_changes'] if row['mode'] == 'data'))
    elif fault == 'count_mismatch':
        next(row for row in cfg['resources'] if row['address'] == 'aws_instance.x')['count_expression']['constant_value'] = 3
    elif fault == 'map_index':
        changed['index'] = 'b'
    elif fault == 'remote_module':
        cfg['module_calls']['net']['source'] = 'registry.example.test/owner/module/aws'
    elif fault == 'module_scope':
        changed['module_address'] = 'module.other'
    elif fault == 'module_count_unknown':
        cfg['module_calls']['compute']['count_expression'] = {'references':['var.count']}
    elif fault == 'module_change':
        section.pop('after')
    elif fault == 'masked_endpoint':
        section['after_sensitive']['private_ip'] = True
    elif fault == 'malformed_endpoint_mask':
        section['after_sensitive']['private_ip'] = {'unrecognized':False}
    elif fault == 'declared_ip':
        nested = cfg['module_calls']['net']['module']['module_calls']['compute']['module']
        endpoint = next(row for row in nested['resources'] if row['address'] == 'aws_instance.a')
        endpoint.setdefault('expressions', {})['private_ip'] = {'references':['var.ip']}
    elif fault == 'deposed':
        changed['deposed'] = 'old'
    elif fault == 'move':
        changed['previous_address'] = 'aws_instance.previous'
    elif fault == 'unknown_rule':
        change(doc, 'aws_vpc_security_group_ingress_rule.b_ingress_0')['after_unknown']['cidr_ipv4'] = True
    else:
        planned = next(row['values'] for row in _values(doc['planned_values']['root_module'])
                       if row['type'] == 'aws_route_table')
        setv(doc, 'aws_route_table.main', 'route',
             [*planned['route'], {'cidr_block':'0.0.0.0/0','gateway_id':'local'}])
    result = evaluate(doc, source, destination)
    assert result['status'] == 'UNKNOWN' and result['attachment_status'] == 'NOT_VERIFIED'
    assert result['round_trip'] is None
    assert result['reason'] in {'ENDPOINT_DOMAIN_UNRESOLVED', 'PLAN_POLICY_NOT_CERTIFIED'}


def test_explicit_overlay_for_repeated_module_reuses_ordinary_engine():
    doc, source, destination = profile_fixture('module_map', style='modern')
    plan = raw(doc)
    loaded = load_plan(plan)
    original = deepcopy(loaded)
    source_query = overlay(loaded, 'a', ip='10.0.1.10')
    destination_query = overlay(loaded, 'b', ip='10.0.2.20')
    request = {'domains':[dict(source_query['domain'], resource=source, cidrs=[]),
                          dict(destination_query['domain'], resource=destination)],
               'session':dict(source_query['session'], source_resource=source, destination_resource=destination)}
    result = evaluate_hypothetical_session(loaded, request, plan_raw=plan)
    assert result['hypothetical_session']['prediction'] == 'REACHABLE'
    assert result['hypothesis_applied_to_copy'] and not result['live_observation']
    assert loaded == original and '10.0.' not in json.dumps(result)
    with pytest.raises(ValueError, match='identity'):
        evaluate_hypothetical_session(loaded, request, plan_raw=plan+b'\n')


def test_candidate_counts_match_every_concrete_pair_in_a_small_module_fixture():
    doc, source, destination = profile_fixture('module_map', style='modern')
    setv(doc, 'aws_subnet.a', 'cidr_block', '10.0.1.0/28')
    setv(doc, 'aws_subnet.b', 'cidr_block', '10.0.2.0/28')
    setv(doc, 'aws_vpc_security_group_ingress_rule.b_ingress_0', 'cidr_ipv4', '10.0.1.8/30')
    plan = raw(doc)
    loaded = load_plan(plan)
    predicted = Counter()
    for src, dst in product(range(4, 15), repeat=2):
        left = overlay(loaded, 'a', ip=f'10.0.1.{src}')
        right = overlay(loaded, 'b', ip=f'10.0.2.{dst}')
        request = {'domains':[dict(left['domain'], resource=source),dict(right['domain'], resource=destination)],
                   'session':dict(left['session'], source_resource=source, destination_resource=destination)}
        result = evaluate_hypothetical_session(loaded, request, plan_raw=plan)
        predicted[result['hypothetical_session']['prediction']] += 1
    counts = evaluate(doc, source, destination)['round_trip']['counts']
    assert counts == dict(ALLOW=predicted['REACHABLE'], DENY=predicted['BLOCKED'], UNKNOWN=predicted['UNKNOWN'])
    assert counts == dict(ALLOW=44, DENY=77, UNKNOWN=0)


def test_workspace_with_repeated_module_and_replay():
    doc, source, destination = profile_fixture('module_map', style='modern')
    plan = raw(doc)
    entry = file_entry('profile.json', plan)
    app = load_web_app([entry])
    original = deepcopy(app.context())
    body = input_body(app, 'joint_plan_policy', {
        'source_resource':source, 'destination_resource':destination, 'protocol':'TCP',
        'source_port':49152, 'destination_port':443, 'standard_aws_reservations':True,
        'assume_tracked_response':True, 'approved':True, 'source_excluded_ipv4':['10.0.1.8'],
        'destination_excluded_ipv4':[]}, {'plan_file':entry})
    result = analyze_workspace(app, body)
    assert result['result']['round_trip']['candidate_pairs'] == 250*251
    scenario = result['scenario']
    assert scenario['evidence_sha256'] == {'plan_file':sha256(plan).hexdigest()}
    assert not scenario['params']['approved']
    assert app.context() == original and '10.0.' not in json.dumps(result)
    with pytest.raises(ValueError, match='지문'):
        analyze_workspace(app, dict(body, files={'plan_file':file_entry('profile.json', plan+b'\n')},
                                    replay_evidence=scenario['evidence_sha256']))
