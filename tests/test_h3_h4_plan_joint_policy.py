from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json

import pytest

from backend.iac.path_workspace import analyze_workspace
from backend.iac.plan_adapter import load_plan
from backend.iac.prediction_plan_policy import evaluate_plan_joint_policy
from test_h2g_prediction_domain import req
from test_h2g_prediction_session import request as overlay_request
from test_h3_h4_plan_hypothesis import DESTINATION, SOURCE, plan_fixture
from test_h3_h4_workspace import file_entry, input_body
from test_plan_session import change, get, raw
from scripts.serve_cloudpath import load_web_app


def query(identity, **overrides):
    return dict(source_domain=req(base_identity=identity, resource=SOURCE,cidrs=[]),
                destination_domain=req(base_identity=identity,resource=DESTINATION,cidrs=[]),
                protocol='TCP',source_port=49152,destination_port=443,
                approved=True,assume_tracked_response=True) | overrides


def analyze(doc, **overrides):
    plan = raw(doc)
    loaded = load_plan(plan)
    return evaluate_plan_joint_policy(loaded, query(loaded[1], **overrides),plan_raw=plan)


def ready():
    return plan_fixture(SOURCE, DESTINATION)


def test_full_domain_and_model_immutable():
    plan = raw(ready())
    loaded = load_plan(plan)
    before = deepcopy(loaded)
    result = evaluate_plan_joint_policy(loaded,query(loaded[1]),plan_raw=plan)
    assert result['status'] == 'CONDITIONAL_PAIR_ENVELOPE'
    assert result['candidate_pairs'] == 251**2 and result['same_address_pairs_excluded'] == 0
    assert result['attachment_status']=='CERTIFIED_PLAN_RELATIONSHIPS'
    assert result['round_trip']['counts']==dict(ALLOW=251**2,DENY=0,UNKNOWN=0)
    assert result['allocation_status']=='NOT_VERIFIED' and result['connectivity_status']=='NOT_EVALUATED'
    assert loaded == before and '10.0.' not in json.dumps(result)


def _narrow_sg(doc):
    get(doc,'aws_security_group.b')['ingress'][0]['cidr_blocks'] = ['10.0.1.8/30']


def test_attached_sg_mixed_matches():
    doc=ready()
    _narrow_sg(doc)
    result=analyze(doc)
    assert result['request']['counts'] == dict(ALLOW=4*251,DENY=247*251,UNKNOWN=0)
    assert result['round_trip']['coverage'] == 'SPLIT_ENVELOPE'


def test_union_through_two_attached_groups():
    doc=ready()
    _narrow_sg(doc)
    g=get(doc,'aws_security_group.a')
    g['ingress']=[dict(protocol='tcp',from_port=443,to_port=443,cidr_blocks=['10.0.1.12/30'])]
    endpoint=get(doc,DESTINATION)
    endpoint['vpc_security_group_ids']=['sg-a','sg-b']
    change(doc,DESTINATION)['after']['vpc_security_group_ids']=endpoint['vpc_security_group_ids'].copy()
    assert analyze(doc)['round_trip']['counts']['ALLOW']==8*251


def test_nacl_order_and_reply_port():
    doc=ready()
    b=get(doc,'aws_network_acl.b')
    b['ingress'].append(dict(b['ingress'][0],rule_no=1,action='deny',cidr_block='10.0.1.0/25'))
    assert analyze(doc)['request']['counts']==dict(ALLOW=127*251,DENY=124*251,UNKNOWN=0)
    result=analyze(doc,source_port=49153)
    assert result['conditional_response']['counts']==dict(ALLOW=0,DENY=127*251,UNKNOWN=0)
    assert result['round_trip']['coverage']=='NONE'


def test_same_subnet_skips_acl_and_excludes_diagonal():
    doc=ready()
    get(doc,DESTINATION)['subnet_id']=change(doc,DESTINATION)['after']['subnet_id']='subnet-a'
    for side in ('a','b'):
        g=get(doc,'aws_security_group.'+side)
        for direction in ('ingress','egress'):
            g[direction][0]['cidr_blocks']=['10.0.1.0/24']
            get(doc,'aws_network_acl.'+side)[direction]=[]
    result=analyze(doc)
    assert result['nacl_boundary']=='NOT_APPLICABLE' and result['same_address_pairs_excluded']==251
    assert result['candidate_pairs']==251*250 and result['round_trip']['coverage']=='ALL'


@pytest.mark.parametrize('case', ['sensitive_sg','unknown_acl','route','explicit_ip','partial','sg_extra'])
def test_unknown_without_certified_policy(case):
    doc=ready()
    if case=='sensitive_sg':
        change(doc,'aws_security_group.b')['after_sensitive']['ingress']=True
    elif case=='unknown_acl':
        change(doc,'aws_network_acl.b')['after_unknown']['egress']=True
    elif case=='route':
        get(doc,'aws_route_table.main')['route'].append(dict(cidr_block='10.0.2.0/24',gateway_id='local'))
    elif case=='explicit_ip':
        get(doc,SOURCE)['private_ip']='10.0.1.14'
    elif case=='partial':
        doc['complete']=False
    elif case=='sg_extra':
        get(doc,'aws_security_group.b')['ingress'][0]['ip_protocol']='udp'
    result=analyze(doc)
    assert result['reason']=='PLAN_POLICY_NOT_CERTIFIED'
    assert result['round_trip'] is None and result['attachment_status']=='NOT_VERIFIED'


def test_untracked_is_unknown_for_response():
    result=analyze(ready(),assume_tracked_response=False)
    assert result['request']['coverage']=='ALL'
    assert result['round_trip']['counts']==dict(ALLOW=0,DENY=0,UNKNOWN=251**2)


def test_excluded_addresses_bound_to_scope():
    doc=ready()
    source=req(base_identity=load_plan(raw(doc))[1],resource=SOURCE,cidrs=[],excluded_ipv4=['10.0.1.8'])
    _narrow_sg(doc)
    source['base_identity']=load_plan(raw(doc))[1]
    result=analyze(doc,source_domain=source)
    assert result['candidate_pairs']==250*251 and result['round_trip']['counts']['ALLOW']==3*251


def test_bounded_pair_engine_keeps_unknown(monkeypatch):
    import backend.iac.prediction_joint
    monkeypatch.setattr(backend.iac.prediction_joint,'MAX_WORK',0)
    assert analyze(ready())['reason']=='JOINT_POLICY_WORK_LIMIT'


@pytest.mark.parametrize('case',['wrong_plan','not_approved','same_resource'])
def test_rejects_wrong_binding_or_approval(case):
    plan=raw(ready())
    loaded=load_plan(plan)
    payload=query(loaded[1])
    if case=='wrong_plan':
        plan+=b'\n'
    elif case=='not_approved':
        payload['approved']=False
    else:
        payload['destination_domain']['resource']=SOURCE
    with pytest.raises(ValueError):
        evaluate_plan_joint_policy(loaded,payload,plan_raw=plan)


def test_comparison_to_ordinary_engine_for_all_small_domain_pairs():
    from backend.iac.prediction_session import evaluate_hypothetical_session
    doc=ready()
    _narrow_sg(doc)
    for side,num in [('a',1),('b',2)]:
        get(doc,'aws_subnet.'+side)['cidr_block']=f'10.0.{num}.0/28'
    plan=raw(doc)
    loaded=load_plan(plan)
    counts=Counter()
    for src in range(4,15):
        for dst in range(4,15):
            source=overlay_request(loaded,'a',ip=f'10.0.1.{src}')
            dest=overlay_request(loaded,'b',ip=f'10.0.2.{dst}')
            outcome=evaluate_hypothetical_session(loaded,{'domains':[source['domain'],dest['domain']],
                'session':source['session']},plan_raw=plan)['hypothetical_session']['prediction']
            counts[{'REACHABLE':'ALLOW','BLOCKED':'DENY','UNKNOWN':'UNKNOWN'}[outcome]]+=1
    result=evaluate_plan_joint_policy(loaded,query(loaded[1]),plan_raw=plan)
    assert result['candidate_pairs']==121 and result['round_trip']['counts']=={k:counts[k] for k in ('ALLOW','DENY','UNKNOWN')}


def test_workspace_and_replay():
    plan=raw(ready())
    app=load_web_app([file_entry('plan.json',plan)])
    original=deepcopy(app.context())
    body=input_body(app,'joint_plan_policy',dict(source_resource=SOURCE,destination_resource=DESTINATION,
        protocol='TCP',source_port=49152,destination_port=443,standard_aws_reservations=True,
        assume_tracked_response=True,approved=True,source_excluded_ipv4=['10.0.1.8'],destination_excluded_ipv4=[]),
        {'plan_file':file_entry('plan.json',plan)})
    result=analyze_workspace(app,body)
    assert result['result']['round_trip']['candidate_pairs']==250*251
    assert result['scenario']['evidence_sha256']=={'plan_file':sha256(plan).hexdigest()}
    assert result['scenario']['params']['approved'] is False
    assert '10.0.1.8' not in json.dumps(result)
    assert app.context()==original
    modified={**body,'files':{'plan_file':file_entry('plan.json',plan+b'\n')},
              'replay_evidence':result['scenario']['evidence_sha256']}
    with pytest.raises(ValueError,match='지문'):
        analyze_workspace(app,modified)


def test_plan_joint_cli(tmp_path,capsys):
    from scripts.predict_ipv4_domain import main
    plan=raw(ready())
    model=load_plan(plan)
    input_path=tmp_path/'plan.json'
    input_path.write_bytes(plan)
    request_path=tmp_path/'policy.json'
    request_path.write_text(json.dumps(query(model[1])))
    assert main(['--input',str(input_path),'--request',str(request_path),'--plan-joint-policy'])==0
    assert json.loads(capsys.readouterr().out)['round_trip']['coverage']=='ALL'
