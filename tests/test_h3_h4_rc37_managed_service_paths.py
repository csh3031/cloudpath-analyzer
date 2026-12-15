"""Apply the same DNS lifetime to selected and registered ECS/RDS paths."""

from copy import deepcopy
import json

import pytest

from backend.iac.path_workspace import analyze_workspace
from test_h3_h4_ecs_rds_targets import files_for, fixture
from test_h3_h4_workspace import aws, encode, identity, input_body, workspace


def selected_branch(values, docs):
    row = docs['database_targets']['targets'][0]
    files = {role: value for role, value in docs.items() if role != 'database_targets'}
    files['observation'] = row['observation']
    return dict(values, task_id=row['task_id'], rds_source_port=row['source_port']), files


def outcomes(workspace, kind, values, docs):
    params, selected_docs = selected_branch(values, docs)
    selected = input_body(workspace, 'ecs_rds_'+kind, params, files_for(selected_docs))
    all_targets = input_body(workspace, 'ecs_rds_targets_'+kind, values, files_for(docs))
    original = deepcopy((selected, all_targets))
    single = analyze_workspace(workspace, selected)
    grouped = analyze_workspace(workspace, all_targets)
    first = grouped['result']['branches'][0]
    assert (selected, all_targets) == original
    assert single['result']['session_status'] == grouped['result']['session_status'] == 'UNKNOWN'
    assert single['result']['application_status'] == grouped['result']['application_status'] == 'NOT_EVALUATED'
    assert single['view']['request'] == first['request'] and single['view']['response'] == first['response']
    assert single['result']['binding_status'] == first['binding_status']
    assert not single['view']['live_observation'] and not grouped['view']['live_observation']
    return single, grouped, selected


@pytest.mark.parametrize('kind', ['alb', 'nlb'])
@pytest.mark.parametrize('elapsed', [29, 30, 31])
def test_same_dns_expiry_at_listener_time_in_both_product_modes(workspace, kind, elapsed):
    values, docs = fixture(kind)
    docs['node']['collected_at'] = f'2026-11-25T11:00:{elapsed}+00:00'
    first = docs['database_targets']['targets'][0]
    first['observation']['ttl_seconds'] = 30
    single, grouped, selected = outcomes(workspace, kind, values, docs)
    assert single['component_evidence']['database']['destination_endpoint']
    assert single['component_evidence']['database']['request_status'] == 'CONDITIONAL_CANDIDATE'
    if elapsed < 30:
        assert single['result']['binding_status'] == 'CORRELATED_TASK_ENI'
        assert single['view']['request']['first_stop'] == (None if kind == 'alb' else 'BACKEND')
    else:
        assert single['view']['request']['first_stop'] == 'RDS_DNS_TIME_SCOPE_UNCONFIRMED'
        assert grouped['result']['branches'][0]['reason'] == 'RDS_DNS_TIME_SCOPE_UNCONFIRMED'
        assert single['view']['request']['status'] == 'UNKNOWN'
        assert single['view']['response']['status'] == 'NOT_EVALUATED'
        assert all(row['evaluation_mode'] == 'INDEPENDENT_CHECK' for row in single['view']['request']['checks'])
        if kind == 'alb':
            assert grouped['result']['branches'][1]['request']['status'] == 'CONDITIONAL_CANDIDATE'
    replay = dict(selected, replay_evidence=single['scenario']['evidence_sha256'])
    assert analyze_workspace(workspace, replay) == single
    edited = deepcopy(selected_branch(values, docs)[1])
    edited['node']['collected_at'] = '2026-11-25T11:00:40+00:00'
    with pytest.raises(ValueError, match='지문'):
        analyze_workspace(workspace, {**replay, 'files': files_for(edited)})


@pytest.mark.parametrize('role', ['WRITER', 'READER'])
@pytest.mark.parametrize('expire', ['cluster', 'member'])
def test_single_target_respects_cluster_and_member_dns_lifetimes(workspace, role, expire):
    values, docs = fixture()
    values.update(identifier='demo-aurora', endpoint_kind=role)
    current = docs['inventory']['inventory']
    cluster = json.loads(aws('rds_transition_before_inventory'))['inventory']
    existing = {row['NetworkInterfaceId'] for row in current['NetworkInterfaces']}
    current['NetworkInterfaces'].extend(row for row in cluster['NetworkInterfaces']
                                         if row['NetworkInterfaceId'] not in existing)
    current['SecurityGroups'] = [row for row in current['SecurityGroups'] if row['GroupId'] != 'sg-99999999']
    current['SecurityGroups'].extend(row for row in cluster['SecurityGroups'] if row['GroupId'] == 'sg-99999999')
    inv_id = identity('sha256-aws-v2', encode(docs['inventory']))
    docs['node']['inventory_identity'] = inv_id
    docs['rds'] = json.loads(aws('rds_transition_before_configuration'))
    docs['rds']['inventory_identity'] = inv_id
    rds_id = identity('sha256-rds-config-v1', encode(docs['rds']))
    docs['database_targets'].update(inventory_identity=inv_id, rds_input_identity=rds_id)
    answer = json.loads(aws('rds_transition_before_'+role.lower()))
    for row in docs['database_targets']['targets']:
        source = row['observation']
        row['observation'] = dict(answer, source_ip=source['source_ip'], source_eni_id=source['source_eni_id'],
                                  inventory_identity=inv_id, rds_input_identity=rds_id)
    docs['node']['collected_at'] = '2026-11-25T11:00:30+00:00'
    row = docs['database_targets']['targets'][0]['observation']
    row['member_ttl_seconds' if expire == 'member' else 'ttl_seconds'] = 30
    single, grouped, _ = outcomes(workspace, 'alb', values, docs)
    member = single['component_evidence']['database']['member_selection']
    assert member['role'] == role and member['actual_selection'] == 'NOT_EVALUATED'
    assert single['view']['request']['first_stop'] == 'RDS_DNS_TIME_SCOPE_UNCONFIRMED'
    assert grouped['result']['branches'][1]['binding_status'] == 'CORRELATED_TASK_ENI'
