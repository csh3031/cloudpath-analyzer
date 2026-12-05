from base64 import b64decode
from copy import deepcopy
import json

import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.ecs_rds_targets_evidence import FORMAT, compose_ecs_rds_targets
from backend.aws.peering_evidence import _timestamp
from backend.aws.workload_web import analyze_workload_upload
from test_aws_ecs_service_evidence import rolling_inputs
from test_h3_h4_workspace import aws, bridge_inputs, encode, file_entry, identity


def fixture(kind='alb', *, nlb_preserve=False, partial=False, blocked=False):
    values, inputs = bridge_inputs()
    docs = {role: json.loads(b64decode(entry['content_base64'])) for role, entry in inputs.items()}
    if kind == 'alb':
        first, second, _ = rolling_inputs(docs['inventory'], docs['ecs'], docs['service'], docs['health'])
        endpoints = [('10.0.1.60', 'eni-33333333'), ('10.0.1.61', 'eni-33333334')]
        if partial:
            docs['health']['target_groups'][0]['TargetHealthDescriptions'][1]['Target']['Port'] = 8080
        if blocked:
            net = docs['inventory']['inventory']
            group = deepcopy(net['SecurityGroups'][0])
            group.update(GroupId='sg-33333334', IpPermissions=[])
            net['SecurityGroups'].append(group)
            next(e for e in net['NetworkInterfaces'] if e['NetworkInterfaceId']=='eni-33333334')['Groups'] = [
                {'GroupId': 'sg-33333334'}]
    else:
        docs['node'] = json.loads(aws('ecs_elb_path_nlb_nodes'))
        profile = 'preserve' if nlb_preserve else 'translate'
        docs['attributes'] = json.loads(aws('ecs_elb_path_nlb_'+profile))
        docs.pop('rules')
        values.pop('host')
        values.pop('path')
        values.update(node_eni_id='eni-55555556', load_balancer_id='2'*16,
                      service_arn='arn:aws:ecs:ap-northeast-2:000000000000:service/demo/demo-tcp')
        first, second = docs['ecs']['tasks'][1], None
        endpoints = [('10.0.2.60', 'eni-44444444')]
    inv = identity('sha256-aws-v2', encode(docs['inventory']))
    ecs = identity('sha256-ecs-task-v1', encode(docs['ecs']))
    lb = identity('sha256-elbv2-v1', encode(docs['elbv2']))
    for role in ('rds', 'node'):
        docs[role]['inventory_identity'] = inv
    for role in ('node', 'health', 'attributes'):
        if role in docs:
            docs[role]['elbv2_input_identity'] = lb
    docs['service']['ecs_input_identity'] = ecs
    rds = identity('sha256-rds-config-v1', encode(docs['rds']))
    observation = docs.pop('observation')
    tasks = [(first, endpoints[0]), (second, endpoints[-1])] if second else [(first, endpoints[0])]
    docs['database_targets'] = {
        'schema': FORMAT, 'inventory_identity': inv, 'ecs_input_identity': ecs, 'rds_input_identity': rds,
        'targets': [
            {'task_id': t['taskArn'].rsplit('/', 1)[-1], 'source_port': 50000,
             'observation': {**observation, 'inventory_identity': inv, 'rds_input_identity': rds,
                             'source_ip': ip, 'source_eni_id': eni}}
            for t, (ip, eni) in tasks
        ],
    }
    for field in ('task_id', 'rds_source_port'):
        del values[field]
    return values, docs


def files_for(docs):
    return {k: file_entry(k+'.json', encode(doc)) for k, doc in docs.items()}


def evaluate(values, docs, kind='alb', *, allow_partial=True):
    before = deepcopy((values, docs))
    files = files_for(docs)
    roles = set(files)-{'database_targets', 'rds'}
    front = analyze_workload_upload(
        {'input_identity': 'fixture', 'mode': 'ecs_path_'+kind, 'files': {k: files[k] for k in roles},
         'params': {k: v for k, v in values.items() if k not in ('identifier', 'endpoint_kind', 'external_client')}},
        'fixture', external_client=values['external_client'], allow_partial_targets=allow_partial)['result']
    authored = compose_ecs_rds_targets(
        front, *(encode(docs[k]) for k in ('inventory', 'ecs', 'rds', 'database_targets')),
        values['identifier'], values['endpoint_kind'],
        frontend_times=tuple(_timestamp(docs[k]['collected_at']) for k in roles),
    )
    assert (values, docs) == before
    assert authored['target_selection'] == 'NOT_OBSERVED' and not authored['live_observation']
    assert authored['session_status'] == 'UNKNOWN' and authored['application_status'] == 'NOT_EVALUATED'
    assert authored['authentication_status'] == 'NOT_EVALUATED'
    assert authored['target_paths_input_identity'] == identity('sha256-ecs-rds-target-paths-v1', encode(docs['database_targets']))
    return authored


def test_two_registered_targets_preserve_request_response_and_health_separately():
    r = evaluate(*fixture(blocked=True))
    a, b = r['branches']
    assert r['branch_counts'] == {'request': {'CONDITIONAL_CANDIDATE': 1, 'BLOCKED': 1},
                                 'response': {'CONDITIONAL_CANDIDATE': 1, 'NOT_EVALUATED': 1}}
    assert a['binding_status'] == b['binding_status'] == 'CORRELATED_TASK_ENI'
    assert a['request']['first_stop'] is None and b['request']['first_stop'] == 'BACKEND'
    assert a['health_check']['request']['status'] == 'BLOCKED'
    assert b['request']['checks'][-1]['evaluation_mode'] == 'INDEPENDENT_CHECK'
    assert [s['label'] for s in a['segments']] == ['FRONTEND', 'BACKEND', 'RDS']
    assert [r['stage'] for r in a['response']['checks']] == ['RDS', 'BACKEND', 'FRONTEND']
    view = describe_path('ecs_rds_targets', r)
    assert view['branches'] == r['branches']
    assert view['request']['status'] == r['frontend']['request_status']
    assert view['connectivity_status'] == 'UNKNOWN'


@pytest.mark.parametrize('preserved', [False, True])
def test_nlb_translation_scope_uses_existing_engine_and_preserves_db_leg(preserved):
    r = evaluate(*fixture('nlb', nlb_preserve=preserved), kind='nlb')
    branch, = r['branches']
    backend = branch['segments'][1]
    assert branch['binding_status'] == 'CORRELATED_TASK_ENI'
    assert backend['request']['first_stop'] == 'DESTINATION_SG_INGRESS'
    assert branch['request']['first_stop'] == 'BACKEND'
    assert branch['segments'][-1]['request']['status'] == 'CONDITIONAL_CANDIDATE'
    assert branch['response']['status'] == 'NOT_EVALUATED'


def test_unmapped_registration_does_not_erase_other_exact_branch():
    values, docs = fixture(partial=True)
    good, unmatched = evaluate(values, docs)['branches']
    assert good['request']['status'] == 'CONDITIONAL_CANDIDATE'
    assert unmatched['reason'] == 'ECS_TARGET_REGISTRATION_UNCONFIRMED'
    assert unmatched['request']['first_stop'] == 'ECS_BINDING'
    assert evaluate(values, docs)['unmapped_registration_count'] == 1
    legacy = evaluate(values, docs, allow_partial=False)
    assert all(b['binding_status'] == 'UNKNOWN' for b in legacy['branches'])


def test_missing_and_unregistered_evidence_remain_explicit():
    values, docs = fixture()
    docs['database_targets']['targets'][1]['task_id'] = '8'*32
    a, b, extra = evaluate(values, docs)['branches']
    assert a['binding_status'] == 'CORRELATED_TASK_ENI'
    assert b['reason'] == 'RDS_TARGET_EVIDENCE_MISSING' and b['request']['first_stop'] == 'RDS'
    assert extra['reason'] == 'ECS_TARGET_NOT_REGISTERED' and extra['request']['first_stop'] == 'ECS_BINDING'


@pytest.mark.parametrize('fault', ['wrong_eni', 'malformed', 'ttl_expired', 'wide_window'])
def test_per_task_observation_mismatch_or_staleness_does_not_erase_other_branch(fault):
    values, docs = fixture()
    observation = docs['database_targets']['targets'][1]['observation']
    if fault == 'wrong_eni':
        observation['source_eni_id'] = 'eni-33333333'
        expected = 'RDS_PATH_EVIDENCE_IDENTITY_MISMATCH'
    elif fault == 'malformed':
        del observation['format']
        expected = 'RDS_TARGET_OBSERVATION_INVALID'
    elif fault == 'ttl_expired':
        docs['node']['collected_at'] = '2026-11-25T11:00:30+00:00'
        observation['ttl_seconds'] = 30
        expected = 'RDS_DNS_TIME_SCOPE_UNCONFIRMED'
    else:
        docs['node']['collected_at'] = '2026-11-25T11:03:00+00:00'
        # Keep the first/default answer valid at the same analysis moment.
        docs['database_targets']['targets'][0]['observation']['ttl_seconds'] = 600
        observation.update(collected_at='2026-11-25T10:57:00+00:00',
                           resolved_at='2026-11-25T10:57:00+00:00', ttl_seconds=600)
        expected = 'EVIDENCE_TIME_WINDOW'
    a, b = evaluate(values, docs)['branches']
    assert a['request']['status'] == 'CONDITIONAL_CANDIDATE'
    assert b['reason'] == expected and b['request']['status'] == 'UNKNOWN'
    assert b['response']['status'] == 'NOT_EVALUATED'


@pytest.mark.parametrize('key', ['inventory_identity', 'ecs_input_identity', 'rds_input_identity'])
def test_wrapper_must_name_same_shared_inputs(key):
    values, docs = fixture()
    docs['database_targets'][key] = 'wrong'
    result = evaluate(values, docs)
    assert result['status'] == 'UNKNOWN' and result['reason'] == 'ECS_RDS_TARGETS_INPUT_MISMATCH'
    assert all(b['request']['status'] == 'UNKNOWN' and b['binding_status'] == 'UNKNOWN'
               for b in result['branches'])


@pytest.mark.parametrize('fault', ['duplicate', 'invalid_port', 'oversized', 'unsupported_field'])
def test_invalid_wrapper_is_rejected(fault):
    values, docs = fixture()
    entries = docs['database_targets']['targets']
    if fault == 'duplicate':
        entries.append(deepcopy(entries[0]))
    elif fault == 'invalid_port':
        entries[0]['source_port'] = True
    elif fault == 'oversized':
        entries *= 9
    else:
        entries[0]['unknown'] = True
    with pytest.raises(ValueError):
        evaluate(values, docs)


@pytest.mark.parametrize('role', ['WRITER', 'READER'])
def test_cluster_answer_member_is_preserved_without_inferred_runtime_choice(role):
    values, docs = fixture()
    values.update(identifier='demo-aurora', endpoint_kind=role)
    inv = docs['inventory']['inventory']
    template = json.loads(aws('rds_transition_before_inventory'))['inventory']
    ids = {r['NetworkInterfaceId'] for r in inv['NetworkInterfaces']}
    inv['NetworkInterfaces'].extend(r for r in template['NetworkInterfaces'] if r['NetworkInterfaceId'] not in ids)
    db_sg = next(r for r in template['SecurityGroups'] if r['GroupId'] == 'sg-99999999')
    inv['SecurityGroups'] = [r for r in inv['SecurityGroups'] if r['GroupId'] != 'sg-99999999'] + [db_sg]
    inv_id = identity('sha256-aws-v2', encode(docs['inventory']))
    docs['node']['inventory_identity'] = inv_id
    docs['rds'] = json.loads(aws('rds_transition_before_configuration'))
    docs['rds']['inventory_identity'] = inv_id
    rds_id = identity('sha256-rds-config-v1', encode(docs['rds']))
    targets = docs['database_targets']
    targets.update(inventory_identity=inv_id, rds_input_identity=rds_id)
    answer = json.loads(aws('rds_transition_before_'+role.lower()))
    for row in targets['targets']:
        src = row['observation']
        row['observation'] = {**answer, 'source_ip': src['source_ip'], 'source_eni_id': src['source_eni_id'],
                              'inventory_identity': inv_id, 'rds_input_identity': rds_id}
    a, b = evaluate(values, docs)['branches']
    for branch in (a, b):
        member = branch['rds_member_selection']
        assert member['identifier'] == 'demo-'+role.lower() and member['role'] == role
        assert member['actual_selection'] == 'NOT_EVALUATED'
    a_row, b_row = targets['targets']
    docs['node']['collected_at'] = '2026-11-25T11:00:30+00:00'
    b_row['observation']['member_ttl_seconds'] = 30
    a, b = evaluate(values, docs)['branches']
    assert a['binding_status'] == 'CORRELATED_TASK_ENI'
    assert b['binding_status'] == 'UNKNOWN' and b['reason'] == 'RDS_DNS_TIME_SCOPE_UNCONFIRMED'


def test_normal_path_workspace_entrypoint_keeps_wrapper_fingerprint_and_original_immutable():
    from backend.iac.path_workspace import analyze_workspace
    from scripts.serve_cloudpath import load_web_app
    from test_h3_h4_workspace import HCL, input_body

    values, docs = fixture(blocked=True)
    files = files_for(docs)
    app = load_web_app([file_entry(HCL.name, HCL.read_bytes())])
    before = deepcopy((app.snapshot, files))
    req = input_body(app, 'ecs_rds_targets_alb', values, files)
    result = analyze_workspace(app, req)
    assert result['view']['branches'] == result['result']['branches']
    assert result['scenario']['evidence_sha256']['database_targets'] == identity(
        'sha256', encode(docs['database_targets'])).removeprefix('sha256:')
    assert analyze_workspace(app, {**req, 'replay_evidence': result['scenario']['evidence_sha256']}) == result
    assert (app.snapshot, files) == before
