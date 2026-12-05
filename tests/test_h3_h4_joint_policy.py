import copy
from collections import Counter
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import random

import pytest

from backend.iac.path_workspace import analyze_workspace, workspace_context
from backend.iac.prediction_joint import evaluate_joint_policy
from backend.iac.plan_adapter import load_plan
from backend.iac.upload_snapshot import load_snapshot
from scripts.serve_cloudpath import load_web_app
from test_h2g_prediction_domain import loaded, req
from test_h2g_prediction_policy import acl, layer, route, sg
from test_h3_h4_workspace import file_entry, input_body
from test_iac_common_model import r
from test_plan_session import change, fixture, raw


def declarations(cidr='10.0.1.0/28', *, subnet=None, vpc='a', extra=()):
    subnet_id = 'a' if subnet is None else 'b'
    resources = []
    if subnet is not None:
        resources.append(r('aws_subnet.b', vpc_id='${aws_vpc.'+vpc+'.id}', cidr_block=subnet))
    if vpc != 'a':
        resources.append(r('aws_vpc.b', cidr_block='10.0.0.0/16'))
    resources.append(r('aws_instance.b', subnet_id='${aws_subnet.'+subnet_id+'.id}'))
    return loaded(cidr, extra=(*resources, *extra))


def joint(identity=None, *, tracked=True):
    request = dict(
        source_sg_egress=layer([sg('0.0.0.0/0')]), source_nacl_egress=layer([acl(100,'ALLOW','0.0.0.0/0')]),
        source_route=layer([route('0.0.0.0/0')]), destination_sg_ingress=layer([sg('0.0.0.0/0')]),
        destination_nacl_ingress=layer([acl(100,'ALLOW','0.0.0.0/0')]),
    )
    response = dict(
        destination_nacl_egress=layer([acl(100,'ALLOW','0.0.0.0/0',ports=[49152,49152])]),
        destination_route=layer([route('0.0.0.0/0')]),
        source_nacl_ingress=layer([acl(100,'ALLOW','0.0.0.0/0',ports=[49152,49152])]),
    )
    src = req(cidrs=[])
    if identity is not None:
        src['base_identity'] = identity
    return dict(source_domain=src, destination_domain={**src,'resource':'aws_instance.b'},
                protocol='TCP',source_port=49152,destination_port=443,assume_tracked_response=tracked,
                request_layers=request,response_layers=response)


HCL = b'''
resource "aws_vpc" "a" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_subnet" "a" {
  cidr_block = "10.0.1.0/28"
  vpc_id = aws_vpc.a.id
}
resource "aws_instance" "a" {
  subnet_id = aws_subnet.a.id
}
resource "aws_instance" "b" {
  subnet_id = aws_subnet.a.id
}
'''


def test_real_hcl_shared_subnet():
    env = load_snapshot([file_entry('pair.tf',HCL)])
    request = joint(env[1])
    before = copy.deepcopy((env,request))
    report = evaluate_joint_policy(env,request)
    assert report['candidate_pairs'] == 110
    assert report['same_address_pairs_excluded'] == 11
    assert report['round_trip'] == {
        'candidate_pairs':110, 'coverage':'ALL', 'counts':{'ALLOW':110,'DENY':0,'UNKNOWN':0}}
    assert report['connectivity_status'] == 'NOT_EVALUATED'
    assert report['feasible_predicate'] == 'UNKNOWN'
    assert (env,request) == before
    assert '0.0.0.0/0' not in json.dumps(report)


def test_separate_forward_and_reverse_ports():
    request = joint()
    request['source_port'] = 443
    report = evaluate_joint_policy(declarations(),request)
    assert report['request']['coverage'] == 'ALL'
    assert report['conditional_response']['coverage'] == report['round_trip']['coverage'] == 'NONE'


def test_joint_reply_only_same_request_subset():
    request = joint()
    request['request_layers']['destination_sg_ingress'] = layer([sg('10.0.1.4/30')])
    request['response_layers']['destination_route'] = layer([route('10.0.1.8/29')])
    report = evaluate_joint_policy(declarations(),request)
    assert report['request']['counts'] == {'ALLOW':40,'DENY':70,'UNKNOWN':0}
    assert report['conditional_response']['counts'] == {'ALLOW':0,'DENY':40,'UNKNOWN':0}
    assert report['round_trip']['counts'] == {'ALLOW':0,'DENY':110,'UNKNOWN':0}


def test_overlap_exclusions_not_double_counted():
    request = joint()
    request['source_domain']['excluded_ipv4'] = ['10.0.1.4','10.0.1.5']
    request['destination_domain']['excluded_ipv4'] = ['10.0.1.5','10.0.1.6','10.0.1.7']
    report = evaluate_joint_policy(declarations(),request)
    assert report['candidate_pairs'] == 9*8-7
    assert report['same_address_pairs_excluded'] == 7


def test_no_distinct_pair_is_unknown():
    request = joint()
    for key in ('source_domain','destination_domain'):
        request[key]['excluded_ipv4'] = [f'10.0.1.{n}' for n in range(5,15)]
    report = evaluate_joint_policy(declarations(),request)
    assert (report['status'],report['reason'],report['candidate_pairs'],report['same_address_pairs_excluded']) == (
        'UNKNOWN','NO_DISTINCT_CANDIDATES',0,1)


@pytest.mark.parametrize('missing', ['destination_sg_ingress','source_nacl_egress','source_route'])
def test_incomplete_request_withholds_reply(missing):
    request = joint()
    request['request_layers'][missing]['complete_assertion'] = False
    report = evaluate_joint_policy(declarations(),request)
    assert report['request']['counts']['UNKNOWN'] == 110
    assert report['conditional_response']['candidate_pairs'] == 0
    assert report['round_trip']['coverage'] == 'UNKNOWN'


def test_untracked_reply():
    report = evaluate_joint_policy(declarations(),joint(tracked=False))
    assert report['request']['coverage'] == 'ALL'
    assert report['conditional_response']['counts']['UNKNOWN'] == 110


@pytest.mark.parametrize('subnet,vpc,reason', [
    ('10.0.1.0/28','a','SUBNET_CIDR_CONFLICT'),
    ('10.0.2.0/28','b','JOINT_POLICY_VPC_UNSUPPORTED'),
])
def test_subnet_or_vpc_conflict(subnet,vpc,reason):
    report = evaluate_joint_policy(declarations(subnet=subnet,vpc=vpc),joint())
    assert report['candidate_pairs'] is None and report['reason'] == reason


def test_separate_subnets_keep_all_distinct_pairs():
    report = evaluate_joint_policy(declarations(subnet='10.0.2.0/28'),joint())
    assert report['candidate_pairs'] == 121 and report['same_address_pairs_excluded'] == 0


def test_tie_lpm_and_ordered_nacl():
    request = joint()
    request['request_layers']['source_route'] = layer([
        route('10.0.1.0/28','ACTIVE'),route('10.0.1.4/30','BLACKHOLE'),route('10.0.1.4/30','ACTIVE')])
    request['request_layers']['source_nacl_egress'] = layer([
        acl(200,'ALLOW'),acl(100,'DENY','10.0.1.4/31')])
    report = evaluate_joint_policy(declarations(),request)
    assert report['request']['counts'] == {'ALLOW':70,'DENY':20,'UNKNOWN':20}
    assert report['request']['coverage'] == 'UNKNOWN'
    assert report['conditional_response']['candidate_pairs'] == 70


def test_large_arithmetic_and_work_limit(monkeypatch):
    import backend.iac.prediction_joint as analyzer
    env = declarations('10.0.0.0/16')
    report = evaluate_joint_policy(env,joint())
    assert report['candidate_pairs'] == 65531*65530 and report['round_trip']['coverage'] == 'ALL'
    monkeypatch.setattr(analyzer,'MAX_WORK',1)
    bounded = evaluate_joint_policy(env,joint())
    assert bounded['reason'] == 'JOINT_POLICY_WORK_LIMIT' and bounded['round_trip'] is None


@pytest.mark.parametrize('bad_field,bad_value', [
    ('source_port', True), ('destination_port', 65536), ('protocol','icmp'), ('assume_tracked_response',1),
])
def test_bad_typed_request(bad_field,bad_value):
    request = {**joint(),bad_field:bad_value}
    with pytest.raises(ValueError):
        evaluate_joint_policy(declarations(),request)


def test_plan_known_constraints_and_sensitive_data():
    doc = fixture()
    for name in ('aws_instance.a','aws_instance.b'):
        change(doc,name)['after_unknown'] = {'private_ip':True}
    plan = load_plan(raw(doc))
    report = evaluate_joint_policy(plan,joint(plan[1]))
    assert report['candidate_pairs']==251*251 and report['round_trip']['coverage']=='ALL'
    assert report['domains']['source']['source'] == 'TERRAFORM_PLAN_JSON'
    change(doc,'aws_instance.a')['after_sensitive'] = {'private_ip':True}
    plan = load_plan(raw(doc))
    report = evaluate_joint_policy(plan,joint(plan[1]))
    assert report['reason'] == 'ENDPOINT_DOMAIN_UNRESOLVED' and report['candidate_pairs'] is None


def test_exact_symbolic_results_against_small_enumerated_pairs():
    rng = random.Random(702)
    cidrs = ['10.0.1.0/28','10.0.1.4/30','10.0.1.4/31','10.0.1.8/29','10.0.1.12/30']
    env = declarations()
    for _ in range(25):
        excluded_left = rng.sample(range(4,15),3)
        excluded_right = rng.sample(range(4,15),4)
        request = joint(tracked=rng.choice((True,False)))
        for key,excluded in [('source_domain',excluded_left),('destination_domain',excluded_right)]:
            request[key]['excluded_ipv4'] = [f'10.0.1.{n}' for n in excluded]
        req, res = request['request_layers'], request['response_layers']
        sg_cidr, deny_cidr, reverse_drop = [IPv4Network(rng.choice(cidrs)) for _ in range(3)]
        req['destination_sg_ingress'] = layer([sg(str(sg_cidr))])
        req['source_nacl_egress'] = layer([acl(10,'DENY',str(deny_cidr)),acl(100,'ALLOW')])
        res['destination_route'] = layer([route(),route(str(reverse_drop),'BLACKHOLE')]) if reverse_drop.prefixlen>28 else layer([route(state='BLACKHOLE')])
        counts = Counter()
        for left in range(4,15):
            for right in range(4,15):
                if left==right or left in excluded_left or right in excluded_right:
                    continue
                left_ip,right_ip = (IPv4Address(f'10.0.1.{n}') for n in (left,right))
                if left_ip not in sg_cidr or right_ip in deny_cidr or left_ip in reverse_drop:
                    counts['DENY'] += 1
                elif request['assume_tracked_response']:
                    counts['ALLOW'] += 1
                else:
                    counts['UNKNOWN'] += 1
        report = evaluate_joint_policy(env,request)
        assert all(report['round_trip']['counts'][key] == counts[key] for key in ('ALLOW','DENY','UNKNOWN'))
        assert report['candidate_pairs'] == sum(counts.values())


def test_workspace_evidence_and_replay():
    app = load_web_app([file_entry('pair.tf',HCL)])
    ctx = workspace_context(app)
    request = joint(app.identity)
    doc = {key:request[key] for key in ('request_layers','response_layers')}
    doc.update(source_excluded_ipv4=[],destination_excluded_ipv4=[])
    data = json.dumps(doc).encode()
    files = {'directional_policy':file_entry('assertions.json',data)}
    params = dict(source_resource='aws_instance.a',destination_resource='aws_instance.b',
                  protocol='TCP',source_port=49152,destination_port=443,
                  standard_aws_reservations=True,assume_tracked_response=True)
    body = input_body(app,'joint_policy',params,files)
    result = analyze_workspace(app,body)
    assert result['result']['candidate_pairs'] == 110
    assert 'request_layers' not in json.dumps(result['scenario'])
    expect = {'directional_policy':sha256(data).hexdigest()}
    assert result['scenario']['evidence_sha256'] == expect
    assert all(not row['complete_assertion'] for row in ctx['directional_policy_template']['request_layers'].values())
    assert analyze_workspace(app,{**body,'replay_evidence':expect}) == result
    with pytest.raises(ValueError,match='지문'):
        analyze_workspace(app,{**body,'replay_evidence':expect,
                                'files':{'directional_policy':file_entry('assertions.json',data+b'\n')}})
    with pytest.raises(ValueError):
        analyze_workspace(app,{**body,'files':{}})


def test_cli_real_hcl(tmp_path,capsys):
    from scripts.predict_ipv4_domain import main

    source = tmp_path/'pair.tf'
    source.write_bytes(HCL)
    env = load_snapshot([file_entry(source.name,HCL)])
    request = tmp_path/'joint-policy.json'
    request.write_text(json.dumps(joint(env[1])))
    assert main(['--input',str(source),'--request',str(request),'--joint-policy']) == 0
    assert json.loads(capsys.readouterr().out)['candidate_pairs'] == 110
