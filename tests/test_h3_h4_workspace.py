import base64
from hashlib import sha256
import json
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from backend.aws.peering_web import analyze_peering_upload
from backend.aws.workload_web import analyze_workload_upload
from backend.iac.path_workspace import analyze_workspace, workspace_context
from backend.iac.upload_snapshot import package_project_folder, read_project_zip
from scripts.serve_cloudpath import create_server, load_web_app
from test_aws_peering_web import body as peering
from test_web_analysis import payload


DEMO = Path('samples/aws/phase7_demo')
HCL = Path('samples/terraform/session_demo.tf')


def file_entry(name, raw):
    return {'name': name, 'content_base64': base64.b64encode(raw).decode()}


def aws(name):
    return (DEMO / f'{name}.json').read_bytes()


def encode(doc):
    return json.dumps(doc).encode()


def identity(prefix, raw):
    return prefix + ':' + sha256(raw).hexdigest()


@pytest.fixture
def workspace():
    return load_web_app([file_entry(HCL.name, HCL.read_bytes())])


def input_body(app, mode, params, files=None):
    return {'input_identity': app.identity, 'mode': mode, 'params': params, 'files': files or {}}


@pytest.mark.parametrize('overrides,verdict,first_stop', [
    ({}, 'REACHABLE', None),
    ({'destination_port': 5432}, 'BLOCKED', 'REQ04'),
    ({'source_port': 49153}, 'BLOCKED', 'RET02'),
    ({'complete_config': False, 'complete_routing_config': False, 'assume_direct_private': False},
     'UNKNOWN', 'REQ02'),
])
def test_real_hcl_direct(workspace, overrides, verdict, first_stop):
    original = payload(workspace, **overrides)
    params = {k: v for k, v in original.items() if k != 'input_identity'}
    answer = analyze_workspace(workspace, input_body(workspace, 'iac_direct', params))
    assert answer['result'] == workspace.analyze(original)
    assert answer['view']['connectivity_status'] == verdict
    stop = answer['view']['request']['first_stop'] or answer['view']['response']['first_stop']
    assert stop == first_stop
    assert answer['evidence_source_label'] == 'Terraform 선언'
    assert not answer['view']['live_observation']


@pytest.mark.parametrize('blocked', [False, True])
def test_peering_keeps_result_and_rejects_changed_replay(workspace, blocked):
    doc = {**peering(blocked), 'input_identity': workspace.identity}
    roles = ('source_file', 'destination_file', 'peering_file')
    body = input_body(workspace, 'peering', {k: v for k, v in doc.items() if k not in (*roles, 'input_identity')},
                      {k: doc[k] for k in roles})
    answer = analyze_workspace(workspace, body)
    assert answer['result'] == analyze_peering_upload(doc, workspace.identity)['result']
    assert answer['view']['request']['status'] == ('BLOCKED' if blocked else 'CONDITIONAL_CANDIDATE')
    assert answer['evidence_source_label'] == '첨부 AWS 인벤토리 및 증거'
    assert 'content_base64' not in json.dumps(answer['scenario'])
    assert analyze_workspace(workspace, {**body, 'replay_evidence': answer['scenario']['evidence_sha256']}) == answer
    changed = dict(body['files'], peering_file=file_entry('peering.json', b'{}'))
    with pytest.raises(ValueError, match='지문'):
        analyze_workspace(workspace, {**body, 'files': changed, 'replay_evidence': answer['scenario']['evidence_sha256']})


def bridge_inputs(*, db_blocked=False, time_gap=False, selected='1', external=False):
    mapping = {'inventory': 'ecs_elb_path_inventory', 'ecs': 'ecs_service_tasks', 'service': 'ecs_service_evidence',
               'elbv2': 'ecs_elb_path_elbv2', 'health': 'ecs_elb_path_health', 'node': 'ecs_elb_path_alb_nodes',
               'rules': 'alb_rules', 'rds': 'rds_path_ecs_configuration', 'observation': 'rds_path_ecs_observation'}
    docs = {k: json.loads(aws(name)) for k, name in mapping.items()}
    if external:
        from test_aws_ecs_elb_path_evidence import external_alb
        external_alb({'inv': docs['inventory'], 'elb': docs['elbv2']})
    docs['observation'].update(source_ip='10.0.1.60', source_eni_id='eni-33333333')
    db = json.loads(aws('rds_path_ecs_inventory'))['inventory']
    for key in ('NetworkInterfaces', 'SecurityGroups'):
        docs['inventory']['inventory'][key].append(db[key][-1])
    if db_blocked:
        docs['inventory']['inventory']['SecurityGroups'][-1]['IpPermissions'] = []
    if time_gap:
        docs['node']['collected_at'] = '2026-11-25T11:03:00+00:00'
        docs['observation']['collected_at'] = '2026-11-25T10:57:00+00:00'
        docs['observation']['resolved_at'] = docs['observation']['collected_at']
    inv = identity('sha256-aws-v2', encode(docs['inventory']))
    for role in ('node', 'rds', 'observation'):
        docs[role]['inventory_identity'] = inv
    elb = identity('sha256-elbv2-v1', encode(docs['elbv2']))
    for role in ('node', 'health'):
        docs[role]['elbv2_input_identity'] = elb
    docs['service']['ecs_input_identity'] = identity('sha256-ecs-task-v1', encode(docs['ecs']))
    docs['observation']['rds_input_identity'] = identity('sha256-rds-config-v1', encode(docs['rds']))
    values = dict(service_arn='arn:aws:ecs:ap-northeast-2:000000000000:service/demo/demo-api',
                  load_balancer_id='1'*16, listener_port=443, client_ip='11.0.0.10' if external else '10.0.1.10',
                  node_eni_id='eni-55555555', external_client=external,
                  client_port=50000, backend_source_port=51000, health_source_port=52000,
                  host='api.example.com', path='/api/items', identifier='demo-mysql', task_id=selected*32,
                  rds_source_port=50000, endpoint_kind='INSTANCE')
    return values, {k: file_entry(mapping[k]+'.json', encode(doc)) for k, doc in docs.items()}


@pytest.mark.parametrize('changes,status,reason', [
    ({}, 'CONDITIONAL_CANDIDATE', None),
    ({'external': True}, 'CONDITIONAL_CANDIDATE', None),
    ({'db_blocked': True}, 'BLOCKED', 'RDS'),
    ({'selected': '0'}, 'UNKNOWN', 'ECS_BINDING'),
    ({'time_gap': True}, 'UNKNOWN', 'EVIDENCE_TIME_WINDOW'),
])
def test_conditional_elb_ecs_rds_actual_adapters(workspace, changes, status, reason):
    values, files = bridge_inputs(**changes)
    original = dict(files)
    answer = analyze_workspace(workspace, input_body(workspace, 'ecs_rds_alb', values, files))
    view = answer['view']
    assert (view['request']['status'], view['request']['first_stop']) == (status, reason)
    assert view['response']['status'] == (status if reason is None else 'NOT_EVALUATED')
    assert view['application_status'] == view['authentication_status'] == 'NOT_EVALUATED'
    assert files == original and workspace.snapshot['iac_common_model']['source'] == 'TERRAFORM_HCL'
    assert answer['scenario']['reenter'] == ['host', 'path']
    assert 'api/items' not in json.dumps(answer['scenario'])


def test_elb_branch_health_remains_independent(workspace):
    values, files = bridge_inputs()
    params = {k: v for k, v in values.items() if k not in ('identifier', 'task_id', 'rds_source_port', 'endpoint_kind')}
    body = input_body(workspace, 'ecs_path_alb', params, {k: v for k, v in files.items() if k not in ('rds', 'observation')})
    answer = analyze_workspace(workspace, body)
    old_body = {**body, 'params': {k: v for k, v in body['params'].items() if k != 'external_client'}}
    assert answer['result'] == analyze_workload_upload(old_body, workspace.identity)['result']
    branch, = answer['view']['branches']
    assert branch['request']['status'] == 'CONDITIONAL_CANDIDATE'
    assert branch['health_check']['request']['status'] == 'BLOCKED'


def test_eks_translation_and_reverse_tuples(workspace):
    roles = {'inventory': 'eks_pod_inventory', 'eks': 'eks_service_session_pods',
             'service': 'eks_service_session_services', 'policy': 'eks_service_session_policy',
             'translation': 'eks_service_translation_evidence'}
    files = {k: file_entry(n+'.json', aws(n)) for k, n in roles.items()}
    params = dict(source_namespace='demo', source_pod='app-1', service_namespace='demo',
                  service_name='demo-tls-443', source_port=50000, service_port=443)
    answer = analyze_workspace(workspace, input_body(workspace, 'eks_service_session', params, files))
    branch, = answer['view']['branches']
    assert branch['request_tuple']['destination_port'] == 443
    assert branch['conditional_reply_tuple']['client_visible_source_ip'] == '172.20.0.11'
    assert answer['view']['connectivity_status'] == 'UNKNOWN'


def test_folder_and_types_preserve_provenance():
    staged = package_project_folder([file_entry('env/dev/main.tf', HCL.read_bytes())])
    assert read_project_zip(staged[0]) == ({'env/dev/main.tf': HCL.read_bytes()}, 0)
    app = load_web_app(staged, root='env/dev')
    assert workspace_context(app)['scope'] == 'hcl'
    inventory = load_web_app([file_entry('inventory.json', aws('ecs_elb_path_inventory'))])
    context = workspace_context(inventory)
    assert context['scope'] == 'inventory'
    assert 'aws_direct' in context['modes'] and 'hypothetical' not in context['modes']
    assert 'SUPPLIED_INVENTORY_ID_LINK' in json.dumps(context['resources'])


@pytest.mark.parametrize('name', ['../main.tf', '.AWS/data.tf', 'mods/../main.tf', 'mods/secrets.json'])
def test_folder_disallows_bad_names(name):
    with pytest.raises(ValueError):
        package_project_folder([file_entry(name, b'')])
    with pytest.raises(ValueError):
        package_project_folder([file_entry('main.tf', b''), file_entry('MAIN.tf', b'')])


def test_http_local_token_and_atomic_upload(workspace):
    with create_server(workspace, 0) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'

        def post(path, body, token=workspace.token, origin=base):
            headers = {'Content-Type': 'application/json', 'Origin': origin, 'X-CloudPath-Token': token}
            with urlopen(Request(base+path, encode(body), headers), timeout=5) as response:
                return json.load(response)

        try:
            with urlopen(base+'/workspace', timeout=5) as response:
                assert '<h1>복합 경로·정책 분석</h1>' in response.read().decode()
            values = {k: v for k, v in payload(workspace).items() if k != 'input_identity'}
            body = input_body(workspace, 'iac_direct', values)
            for token, origin in [('wrong', base), (workspace.token, 'https://example.org')]:
                with pytest.raises(HTTPError) as error:
                    post('/api/path-workspace', body, token, origin)
                assert error.value.code == 403
            with pytest.raises(HTTPError) as error:
                post('/api/upload', {'input_identity': workspace.identity,
                                     'folder_files': [file_entry('../main.tf', b'')]})
            assert error.value.code == 400
            assert post('/api/path-workspace', body)['view']['connectivity_status'] == 'REACHABLE'
            next_doc = post('/api/upload', {'input_identity': workspace.identity,
                            'folder_files': [file_entry('env/main.tf', HCL.read_bytes())], 'root': 'env'})
            assert next_doc['input_identity'] != workspace.identity
            with pytest.raises(HTTPError) as error:
                post('/api/path-workspace', body, next_doc['token'])
            assert error.value.code == 400
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.mark.parametrize('kind', ['interface', 'gateway'])
def test_endpoint_modes_preserve_result(workspace, kind):
    from backend.aws.vpc_endpoint_web import analyze_endpoint_upload
    from test_aws_vpc_endpoint_web import body as endpoint

    original = {**endpoint(kind+'_ec2'), 'input_identity': workspace.identity}
    mode = kind+'_session_ec2'
    body = {**original, 'mode': mode}
    expected = analyze_endpoint_upload(original, workspace.identity)['result']
    answer = analyze_workspace(workspace, body)
    assert answer['result'] == expected
    assert answer['view']['request']['status'] == expected['request_status']


@pytest.mark.parametrize('policy_only', [False, True])
def test_s3_separates_policy_and_network(workspace, policy_only):
    from backend.aws.s3_web import analyze_s3_upload
    from test_aws_s3_web import args, body as s3_body

    fixture = args()
    original = s3_body({'authorization': fixture['authorization']} if policy_only else fixture)
    original['input_identity'] = workspace.identity
    mode = 's3_policy' if policy_only else 's3_' + original['params']['source_kind']
    body = {**original, 'mode': mode, 'params': {k: v for k, v in original['params'].items() if k != 'source_kind'}}
    expected = analyze_s3_upload(original, workspace.identity)['result']
    answer = analyze_workspace(workspace, body)
    assert answer['result'] == expected
    assert answer['view']['authorization_status'] == expected['authorization_status']
    assert answer['view']['connectivity_status'] == expected['network_status']
    assert answer['view']['application_status'] == 'NOT_EVALUATED'


def test_plan_provenance_and_mode_gating():
    plan = Path('samples/terraform/phase56_demo/plan_direct_example.json')
    app = load_web_app([file_entry(plan.name, plan.read_bytes())])
    context = workspace_context(app)
    assert context['scope'] == 'plan'
    assert 'hypothetical' not in context['modes'] and 'iac_direct' in context['modes']
    assert 'RESOLVED_PLAN_ID_LINK' in json.dumps(context['resources'])
