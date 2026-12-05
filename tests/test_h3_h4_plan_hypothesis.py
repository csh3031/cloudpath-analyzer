import copy
from hashlib import sha256
import json

import pytest

from backend.iac.path_workspace import analyze_workspace, workspace_context
from backend.iac.plan_adapter import load_plan
from backend.iac.prediction_session import evaluate_hypothetical_session
from scripts.serve_cloudpath import load_web_app
from test_h2g_prediction_session import request
from test_h3_h4_workspace import file_entry, input_body
from test_plan_session import change, fixture, get, raw


SOURCE = 'aws_instance.a'
DESTINATION = 'aws_instance.b'


def plan_fixture(*addresses):
    doc = fixture()
    for address in addresses:
        values = get(doc, address)
        values.pop('private_ip')
        change(doc, address).update(actions=['create'], before=None,
                                    after=copy.deepcopy(values), after_unknown={'private_ip': True})
    return doc


def run(doc, **query):
    plan = raw(doc)
    loaded = load_plan(plan)
    return evaluate_hypothetical_session(loaded, request(loaded, **query), plan_raw=plan)


@pytest.mark.parametrize(('side', 'options', 'verdict', 'first'), [
    ('a', {}, 'REACHABLE', None),
    ('b', {}, 'REACHABLE', None),
    ('a', {'destination_port':5432}, 'BLOCKED', 'REQ04'),
    ('b', {'source_port':49153}, 'BLOCKED', 'RET02'),
    ('a', {'assume_direct_private':False}, 'UNKNOWN', None),
])
def test_plan_reuses_projected_session(side, options, verdict, first):
    plan = raw(plan_fixture('aws_instance.'+side))
    model = load_plan(plan)
    original = copy.deepcopy(model)
    result = evaluate_hypothetical_session(model, request(model, side, **options), plan_raw=plan)
    assert model == original and load_plan(plan) == original and model[2]['analysis_restricted'] is True
    assert result['base_identity'] == model[1]
    assert result['hypothesis_source'] == 'TERRAFORM_PLAN_JSON'
    assert result['connectivity_status'] == 'NOT_EVALUATED'
    assert result['hypothesis_applied_to_copy'] and not result['live_observation']
    assert result['hypothetical_session']['prediction'] == verdict
    assert result['hypothetical_session']['first_blocker_step'] == first
    assert '10.0.' not in json.dumps(result)


def test_two_hypotheses_and_existing_ingress_policy():
    doc = plan_fixture(SOURCE, DESTINATION)
    get(doc, 'aws_security_group.b')['ingress'][0]['cidr_blocks'] = ['10.0.1.8/30']
    plan = raw(doc)
    loaded = load_plan(plan)
    src = request(loaded, ip='10.0.1.10')
    dest = request(loaded, 'b')
    query = {'domains':[src['domain'],dest['domain']], 'session':src['session']}
    result = evaluate_hypothetical_session(loaded, query, plan_raw=plan)
    assert result['hypothetical_session']['prediction'] == 'REACHABLE'
    query['domains'][0]['hypothesis']['ipv4'] = '10.0.1.12'
    result = evaluate_hypothetical_session(loaded, query, plan_raw=plan)
    assert result['hypothetical_session']['prediction'] == 'BLOCKED'
    assert result['hypothetical_session']['first_blocker_step'] == 'REQ05'


@pytest.mark.parametrize(('case', 'reason'), [
    ('sensitive', 'HYPOTHESIS_NOT_ADMITTED'),
    ('known', 'HYPOTHESIS_NOT_ADMITTED'),
    ('contradictory_after', 'PLAN_HYPOTHESIS_NOT_CERTIFIED'),
    ('contradictory_planned', 'PLAN_HYPOTHESIS_NOT_CERTIFIED'),
    ('declared', 'PLAN_HYPOTHESIS_NOT_CERTIFIED'),
    ('other_unknown', 'PLAN_HYPOTHESIS_NOT_CERTIFIED'),
    ('route', 'PLAN_HYPOTHESIS_NOT_CERTIFIED'),
    ('association', 'PLAN_HYPOTHESIS_NOT_CERTIFIED'),
    ('incomplete', 'PLAN_HYPOTHESIS_NOT_CERTIFIED'),
    ('no_op', 'PLAN_HYPOTHESIS_NOT_CERTIFIED'),
    ('missing_after', 'PLAN_HYPOTHESIS_NOT_CERTIFIED'),
    ('unselected', 'PEER_IDENTITY_NOT_ESTABLISHED'),
])
def test_plan_fail_closed(case, reason):
    doc = plan_fixture(SOURCE)
    patch = change(doc,SOURCE)
    if case == 'sensitive':
        patch['after_sensitive']['private_ip'] = True
    elif case == 'known':
        doc = fixture()
    elif case == 'contradictory_after':
        patch['after']['private_ip'] = '10.0.1.11'
    elif case == 'contradictory_planned':
        get(doc,SOURCE)['private_ip'] = '10.0.1.11'
    elif case == 'declared':
        config = doc['configuration']['root_module']['resources']
        next(row for row in config if row['address'] == SOURCE)['expressions'] = {'private_ip':{'references':['var.ip']}}
    elif case == 'other_unknown':
        change(doc,'aws_network_acl.a')['after_unknown']['ingress'] = True
    elif case == 'route':
        get(doc,'aws_route_table.main')['route'].append({'cidr_block':'10.0.1.0/24','gateway_id':'local'})
    elif case == 'association':
        get(doc,'aws_route_table_association.b')['subnet_id'] = 'subnet-a'
    elif case == 'incomplete':
        doc['complete'] = False
    elif case == 'no_op':
        patch['actions'] = ['no-op']
    elif case == 'missing_after':
        del patch['after']
    elif case == 'unselected':
        doc = plan_fixture(SOURCE,DESTINATION)
    assert run(doc)['reason'] == reason


@pytest.mark.parametrize('ip', ['10.0.1.3','10.0.1.255','10.0.2.20'])
def test_reserved_or_outside(ip):
    assert run(plan_fixture(SOURCE),ip=ip)['reason']=='HYPOTHESIS_NOT_ADMITTED'


def test_stale_raw():
    plan = raw(plan_fixture(SOURCE))
    model = load_plan(plan)
    with pytest.raises(ValueError,match='identity'):
        evaluate_hypothetical_session(model,request(model),plan_raw=plan+b'\n')


def _workspace_arguments(plan, app, **overrides):
    params = {**request((None,app.identity,None))['session'], 'approved':True,
              'standard_aws_reservations':True, 'source_ipv4':'10.0.1.10','destination_ipv4':'', **overrides}
    return input_body(app,'hypothetical_plan',params,{'plan_file':file_entry('candidate.json',plan)})


def test_workspace_reentry_and_source_immutability():
    plan = raw(plan_fixture(SOURCE))
    app = load_web_app([file_entry('candidate.json',plan)])
    initial = copy.deepcopy(app.context())
    body = _workspace_arguments(plan,app)
    result = analyze_workspace(app,body)
    assert result['evidence_source_label'] == '가상 변경 · Terraform 계획'
    assert result['result']['hypothetical_session']['prediction'] == 'REACHABLE'
    scenario = result['scenario']
    assert scenario['evidence_sha256'] == {'plan_file':sha256(plan).hexdigest()}
    assert scenario['reenter'] == ['destination_ipv4','source_ipv4']
    assert not scenario['params']['approved']
    assert '10.0.1.10' not in json.dumps(result)
    with pytest.raises(ValueError):
        analyze_workspace(app,_workspace_arguments(plan,app,approved=False))
    assert app.context()==initial and 'hypothetical' not in workspace_context(app)['modes']


def test_plan_cli(tmp_path, capsys):
    from scripts.predict_ipv4_domain import main
    plan = raw(plan_fixture(SOURCE))
    input_path = tmp_path/'plan.json'
    input_path.write_bytes(plan)
    query_path = tmp_path/'request.json'
    query_path.write_text(json.dumps(request(load_plan(plan))))
    assert main(['--input',str(input_path),'--request',str(query_path),'--plan-session'])==0
    assert json.loads(capsys.readouterr().out)['hypothetical_session']['prediction']=='REACHABLE'
