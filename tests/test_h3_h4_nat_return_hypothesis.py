"""Bind NAT return assumptions to existing static egress analysis."""

from copy import deepcopy
from hashlib import sha256
import json

import pytest

from backend.aws.egress_session_evidence import (
    NAT_RETURN_ASSUMPTIONS,
    NAT_RETURN_FORMAT,
    analyze_internet_egress_session,
)
from backend.aws.snapshot import load_aws_snapshot
from backend.iac.path_workspace import analyze_workspace
from scripts.serve_cloudpath import load_web_app
from test_aws_egress_session_evidence import sample, stage
from test_h3_h4_workspace import file_entry, input_body


SCENARIO = dict(source_ip='10.0.1.10', destination_ip='8.8.8.8',
                source_port=50000, destination_port=443, protocol='tcp')


def encode(doc):
    return json.dumps(doc).encode()


def hypothesis(inventory, *, port=51000):
    nat, = json.loads(inventory)['inventory']['NatGateways']
    address, = nat['NatGatewayAddresses']
    return dict(format=NAT_RETURN_FORMAT, input_identity=load_aws_snapshot(inventory)[1],
                scenario=SCENARIO.copy(), nat_gateway_id=nat['NatGatewayId'],
                nat_private_ip=address['PrivateIp'], nat_public_ip=address['PublicIp'],
                translated_source_port=port, assumptions=dict.fromkeys(NAT_RETURN_ASSUMPTIONS,True))


def evaluate(inventory, doc):
    return analyze_internet_egress_session(
        inventory, SCENARIO['source_ip'], SCENARIO['destination_ip'], SCENARIO['source_port'],
        SCENARIO['destination_port'], nat_return_raw=encode(doc))


def test_explicit_nat_return_keeps_both_tuples_and_reuses_local_route():
    inventory = encode(sample())
    doc = hypothesis(inventory)
    before = deepcopy(doc)
    result = evaluate(inventory, doc)
    assert doc == before
    assert result['request_status'] == result['response_status'] == 'CONDITIONAL_CANDIDATE'
    assert result['session_status'] == result['internet_reachability'] == 'UNKNOWN'
    assert result['live_observation'] is False
    assert result['conditional_first_response_stop'] is None
    matched = result['nat_return_hypothesis']
    assert matched['input_sha256'] == sha256(encode(doc)).hexdigest()
    assert matched['before_reverse_nat'] == dict(source_ip=SCENARIO['destination_ip'],source_port=443,
                                               destination_ip=doc['nat_private_ip'],destination_port=51000)
    assert matched['after_reverse_nat'] == dict(source_ip=SCENARIO['destination_ip'],source_port=443,
                                              destination_ip=SCENARIO['source_ip'],destination_port=50000)
    assert stage(result,'response','NAT_RETURN_ROUTE')['status']=='ALLOW_CANDIDATE'
    assert {row['evaluation_mode'] for row in result['response']} == {'CONDITIONAL_CHECK'}
    assert result['route']['translation']['translated_source_port'] is None


@pytest.mark.parametrize(('port','expected'),[(51000,'BLOCKED'),(51001,'CONDITIONAL_CANDIDATE')])
def test_only_translated_port_used_on_nat_ingress(port, expected):
    config = sample()
    config['inventory']['NetworkAcls'][0]['Entries'].append(
        dict(RuleNumber=90, Protocol='6', RuleAction='deny', Egress=False,
             CidrBlock='8.8.8.8/32', PortRange={'From':51000,'To':51000}))
    inventory = encode(config)
    result = evaluate(inventory,hypothesis(inventory,port=port))
    matched = stage(result,'response','NAT_SUBNET_INGRESS_TRANSLATED_PORT')
    assert matched['translated_port'] == port
    assert result['response_status'] == expected
    assert result['conditional_first_response_stop'] == (
        'NAT_SUBNET_INGRESS_TRANSLATED_PORT' if expected=='BLOCKED' else None)
    source = stage(result,'response','SOURCE_NACL_INGRESS')
    assert source['status']=='ALLOW_CANDIDATE'
    assert source['evaluation_mode']==('INDEPENDENT_CHECK' if expected=='BLOCKED' else 'CONDITIONAL_CHECK')


def test_original_client_port_after_inverse_translation():
    config = sample()
    config['inventory']['NetworkAcls'][0]['Entries'].append(
        dict(RuleNumber=90, Protocol='6', RuleAction='deny', Egress=False,
             CidrBlock='8.8.8.8/32', PortRange={'From':50000,'To':50000}))
    inventory = encode(config)
    result = evaluate(inventory,hypothesis(inventory))
    assert stage(result,'response','NAT_SUBNET_INGRESS_TRANSLATED_PORT')['status']=='ALLOW_CANDIDATE'
    assert result['conditional_first_response_stop']=='SOURCE_NACL_INGRESS'
    assert result['response_status']=='BLOCKED'


def test_return_local_blackhole_does_not_claim_delivery_after_nat():
    config = sample()
    config['inventory']['RouteTables'][0]['Routes'][0]['State']='blackhole'
    inventory = encode(config)
    result = evaluate(inventory,hypothesis(inventory))
    assert result['request_status']=='CONDITIONAL_CANDIDATE'
    assert result['conditional_first_response_stop']=='NAT_RETURN_ROUTE'
    assert result['response_status']=='BLOCKED'
    assert stage(result,'response','SOURCE_NACL_INGRESS')['evaluation_mode']=='INDEPENDENT_CHECK'


@pytest.mark.parametrize(('field','value','reason'),[
    ('input_identity','sha256-aws-v2:other','NAT_RETURN_HYPOTHESIS_IDENTITY_MISMATCH'),
    ('scenario',{**SCENARIO,'destination_port':444},'NAT_RETURN_HYPOTHESIS_IDENTITY_MISMATCH'),
    ('nat_gateway_id','nat-99999999','NAT_RETURN_HYPOTHESIS_MAPPING_UNCONFIRMED'),
    ('nat_private_ip','10.0.2.99','NAT_RETURN_HYPOTHESIS_MAPPING_UNCONFIRMED'),
    ('nat_public_ip','8.8.8.9','NAT_RETURN_HYPOTHESIS_MAPPING_UNCONFIRMED'),
    ('assumptions',{**dict.fromkeys(NAT_RETURN_ASSUMPTIONS, True),'IGW_RETURN_TO_NAT_ASSUMED':False},
     'NAT_RETURN_HYPOTHESIS_ASSUMPTIONS_INCOMPLETE'),
])
def test_incomplete_or_unbound_hypothesis_cannot_select_port(field,value,reason):
    inventory = encode(sample())
    doc = hypothesis(inventory)
    doc[field] = value
    result = evaluate(inventory,doc)
    evidence = result['nat_return_hypothesis']
    assert evidence['status']=='UNKNOWN' and evidence['reason']==reason
    assert 'before_reverse_nat' not in evidence
    assert result['response_status']=='UNKNOWN'
    assert stage(result,'response','NAT_SUBNET_INGRESS_PORT_RANGE')['translated_port'] is None


@pytest.mark.parametrize('port',[True,1023,65536,'51000'])
def test_rejects_malformed_or_out_of_range_port(port):
    inventory = encode(sample())
    with pytest.raises(ValueError,match='Invalid NAT return hypothesis'):
        evaluate(inventory,hypothesis(inventory,port=port))


def test_request_deny_keeps_return_as_independent_checks():
    config = sample()
    config['inventory']['SecurityGroups'][0]['IpPermissionsEgress']=[]
    inventory = encode(config)
    result = evaluate(inventory,hypothesis(inventory))
    assert result['first_request_stop']=='SOURCE_SG_EGRESS'
    assert result['response_status']=='NOT_EVALUATED'
    assert result['conditional_first_response_stop'] is None
    assert {row['evaluation_mode'] for row in result['response']} == {'INDEPENDENT_CHECK'}
    assert not any('translated_port' in row and row['translated_port'] is not None for row in result['response'])


def test_workspace_binds_uploaded_assumptions_and_old_scenario_still_runs():
    inventory = encode(sample())
    app = load_web_app([file_entry('inventory.json',inventory)])
    params = {k:v for k,v in SCENARIO.items() if k!='source_ip'}
    params['source'] = next(i for i,row in enumerate(app.endpoints) if row['ip']==SCENARIO['source_ip'])
    body = input_body(app,'aws_egress',params)
    legacy = analyze_workspace(app,body)
    assert 'nat_return_hypothesis' not in legacy['result'] and legacy['view']['response']['status']=='UNKNOWN'
    doc = hypothesis(inventory)
    entry = file_entry('nat-return.json',encode(doc))
    bound = analyze_workspace(app,{**body,'files':{'nat_return':entry}})
    scenario = bound['scenario']
    assert bound['view']['response']['status']=='CONDITIONAL_CANDIDATE'
    assert scenario['evidence_sha256']['nat_return']==sha256(encode(doc)).hexdigest()
    assert 'nat_public_ip' not in json.dumps(scenario)
    changed = file_entry('nat-return.json',encode({**doc,'translated_source_port':51001}))
    with pytest.raises(ValueError,match='지문'):
        analyze_workspace(app,{**body,'files':{'nat_return':changed},'replay_evidence':scenario['evidence_sha256']})
