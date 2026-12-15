from copy import deepcopy
from hashlib import sha256
import json

import pytest

from backend.aws.private_nat_evidence import ASSUMPTIONS, FORMAT
from backend.aws.tgw_evidence import trace_transit_gateway
from backend.aws.tgw_session_evidence import analyze_tgw_session
from backend.iac.path_workspace import analyze_workspace
from test_aws_egress_session_evidence import sample
from test_h3_h4_tgw_peering_chain import (chain_fixture, route, encode, SOURCE, DESTINATION,
                                         last_ingress_export, SAMPLES)
from test_h3_h4_workspace import file_entry, input_body, workspace

NAT_IP = '10.0.2.30'
NAT_ID = 'nat-12345678'
NAT_SUBNET = 'subnet-87654321'
ATTACH_SUBNET = 'subnet-12345679'


def nat_inventory(*, chain=True):
    if chain:
        source,destination,tgw = chain_fixture()
    else:
        source,destination,tgw = (json.loads((SAMPLES/f'tgw_{name}.json').read_bytes())
                                  for name in ('source_policy_candidate','destination_policy_candidate','evidence'))
    src,dst = (doc['inventory'] for doc in (source,destination))
    nat_source = sample()['inventory']
    nat = deepcopy(nat_source['NatGateways'][0])
    nat['ConnectivityType'] = 'private'
    for key in ('PublicIp','AllocationId','AssociationId'):
        nat['NatGatewayAddresses'][0].pop(key)
    nat_eni = next(e for e in nat_source['NetworkInterfaces'] if e['InterfaceType']=='nat_gateway')
    source['format'] = 'cloudpath-aws-inventory-v2'
    src['NatGateways'].append(nat)
    src['NetworkInterfaces'].append(nat_eni)
    src['Subnets'][1]['AvailabilityZone'] = 'ap-northeast-2a'
    src['Subnets'].append(dict(src['Subnets'][1],SubnetId=ATTACH_SUBNET,CidrBlock='10.0.3.0/24'))
    tgw['TransitGatewayVpcAttachments'][0]['SubnetIds'] = [ATTACH_SUBNET]
    src['RouteTables'].append(dict(
        RouteTableId='rtb-99999999',VpcId=src['Vpcs'][0]['VpcId'],
        Routes=[dict(DestinationCidrBlock='10.1.0.0/16',State='active',NatGatewayId=NAT_ID)],
        Associations=[dict(RouteTableAssociationId='rtbassoc-99999999',SubnetId='subnet-12345678',
                           Main=False,AssociationState={'State':'associated'})]))
    for inv in (src,dst):
        acl = inv['NetworkAcls'][0]
        for subnet in inv['Subnets']:
            if not any(a['SubnetId']==subnet['SubnetId'] for a in acl['Associations']):
                acl['Associations'].append(dict(SubnetId=subnet['SubnetId'],NetworkAclAssociationId='aclassoc-deadbeef'))
        acl['Entries'] = [dict(RuleNumber=100,Protocol='6',RuleAction='allow',Egress=is_out,
                               CidrBlock='0.0.0.0/0',PortRange={'From':1,'To':65535}) for is_out in (False, True)]
    dst['SecurityGroups'][0]['IpPermissions'] = [dict(IpProtocol='tcp',FromPort=443,ToPort=443,
                                                      IpRanges=[{'CidrIp':NAT_IP+'/32'}])]
    return source,destination,tgw


def sidecar(raws, *, port=51001):
    route_result = trace_transit_gateway(*raws,SOURCE,DESTINATION)
    identities = ('source_input_identity','destination_input_identity','tgw_input_identity')
    return dict(format=FORMAT, **{k:route_result[k] for k in identities}, source_ip=SOURCE,
                destination_ip=DESTINATION, source_port=50000, destination_port=443,
                nat_gateway_id=NAT_ID,nat_private_ip=NAT_IP,translated_source_port=port,
                assumptions=dict.fromkeys(ASSUMPTIONS,True))


def evaluate(config=None, *, port=51001, change=None):
    fixtures = nat_inventory() if config is None else config
    original = deepcopy(fixtures)
    raws = tuple(map(encode, fixtures))
    doc = sidecar(raws,port=port)
    if change:
        doc.update(change)
    result = analyze_tgw_session(*raws,SOURCE,DESTINATION,50000,443,private_nat_raw=encode(doc))
    assert fixtures == original
    return result


def step(result,stage,direction='request'):
    return next(s for s in result[direction] if s['stage']==stage)


@pytest.mark.parametrize('chain',[True,False])
def test_private_nat_request_and_reverse_route_uses_translated_ip(chain):
    r = evaluate(nat_inventory(chain=chain))
    assert r['request_status']==r['response_status']=='CONDITIONAL_CANDIDATE', [(s['stage'],s['reason']) for s in r['request']]
    assert r['session_status']=='UNKNOWN' and r['live_observation'] is False
    assert r['translated_tuples']['request_after_snat']['source_ip']==NAT_IP
    assert r['translated_tuples']['return_before_reverse_nat']['destination_port']==51001
    assert r['translated_tuples']['return_after_reverse_nat']['destination_port']==50000
    assert step(r,'DESTINATION_SG_INGRESS')['status']=='ALLOW_CANDIDATE'
    assert step(r,'PRIVATE_NAT_CLIENT_RETURN_ROUTE','response')['status']=='ALLOW_CANDIDATE'
    assert 'SOURCE_SG_EGRESS' not in [s['stage'] for s in r['request']]
    expected = 'TGW_ROUTE_HOP_3' if chain else 'TGW_ROUTE'
    assert step(r,expected)['status']=='ALLOW_CANDIDATE'


@pytest.mark.parametrize(('field','value','reason'), [
    ('source_input_identity','stale','PRIVATE_NAT_HYPOTHESIS_BINDING_MISMATCH'),
    ('destination_input_identity','stale','PRIVATE_NAT_HYPOTHESIS_BINDING_MISMATCH'),
    ('tgw_input_identity','stale','PRIVATE_NAT_HYPOTHESIS_BINDING_MISMATCH'),
    ('source_port',50001,'PRIVATE_NAT_HYPOTHESIS_BINDING_MISMATCH'),
    ('destination_port',444,'PRIVATE_NAT_HYPOTHESIS_BINDING_MISMATCH'),
    ('source_ip','10.0.1.11','PRIVATE_NAT_HYPOTHESIS_BINDING_MISMATCH'),
    ('assumptions',dict.fromkeys(ASSUMPTIONS,False),'PRIVATE_NAT_HYPOTHESIS_ASSUMPTIONS_INCOMPLETE'),
    ('nat_private_ip','10.0.2.31','PRIVATE_NAT_MAPPING_UNCONFIRMED'),
])
def test_unbound_hypothesis_keeps_path_unknown(field,value,reason):
    r=evaluate(change={field:value})
    assert r['private_nat_hypothesis']['reason']==reason
    assert r['request_status']=='UNKNOWN' and r['response_status']=='NOT_EVALUATED'
    assert 'translated_tuples' not in r


@pytest.mark.parametrize('issue',['unavailable','not_private','unconfirmed_eni','shared_az_subnet','v1'])
def test_incomplete_native_mapping_or_scope(issue):
    config=nat_inventory()
    source,_,tgw=config
    if issue=='unavailable':
        source['inventory']['NatGateways'][0]['State']='pending'
    elif issue=='not_private':
        source['inventory']['NatGateways'][0]['ConnectivityType']='public'
    elif issue=='unconfirmed_eni':
        source['inventory']['NetworkInterfaces'][-1]['RequesterManaged']=False
    elif issue=='shared_az_subnet':
        tgw['TransitGatewayVpcAttachments'][0]['SubnetIds']=[NAT_SUBNET]
    else:
        source['format']='cloudpath-aws-inventory-v1'
    r=evaluate(config)
    assert r['request_status']=='UNKNOWN' and 'translated_tuples' not in r
    assert r['route']['reason']==('PRIVATE_NAT_ATTACHMENT_SUBNET_NOT_DISTINCT' if issue=='shared_az_subnet'
                                  else 'PRIVATE_NAT_MAPPING_UNCONFIRMED')


def test_return_tgw_longest_match_is_evaluated_against_nat_ip():
    config=nat_inventory()
    export=last_ingress_export(config[2],reverse=True)
    export['Routes'].append(route(NAT_IP+'/32',None,state='blackhole'))
    r=evaluate(config)
    assert r['request_status']=='CONDITIONAL_CANDIDATE' and r['response_status']=='BLOCKED'
    assert r['conditional_first_response_stop']=='TGW_ROUTE_HOP_3'
    assert r['response'][-1]['evaluation_mode']=='INDEPENDENT_CHECK'


def test_translated_and_original_ports_are_enforced_at_different_boundaries():
    config=nat_inventory()
    acl=config[0]['inventory']['NetworkAcls'][0]
    acl['Entries'].append(dict(RuleNumber=10,Protocol='6',RuleAction='deny',Egress=False,
                               CidrBlock=DESTINATION+'/32',PortRange={'From':51001,'To':51001}))
    r=evaluate(config)
    assert r['response_status']=='BLOCKED' and r['conditional_first_response_stop']=='DESTINATION_WORKLOAD_NACL_INGRESS'
    assert step(r,'PRIVATE_NAT_CLIENT_INGRESS','response')['status']=='ALLOW_CANDIDATE'
    acl['Entries'][-1]['PortRange']={'From':50000,'To':50000}
    r=evaluate(config)
    assert r['response_status']=='BLOCKED' and r['conditional_first_response_stop']=='PRIVATE_NAT_CLIENT_INGRESS'
    assert step(r,'DESTINATION_WORKLOAD_NACL_INGRESS','response')['status']=='ALLOW_CANDIDATE'


def test_request_blackhole_preserves_independent_destination_policy():
    config=nat_inventory()
    config[0]['inventory']['RouteTables'][1]['Routes'][0]['State']='blackhole'
    r=evaluate(config)
    assert r['first_request_stop']=='PRIVATE_NAT_CLIENT_ROUTE' and r['session_status']=='BLOCKED'
    assert r['response_status']=='NOT_EVALUATED'
    assert step(r,'DESTINATION_SG_INGRESS')['evaluation_mode']=='INDEPENDENT_CHECK'


def test_local_return_blackhole_stops_before_client():
    config=nat_inventory()
    config[0]['inventory']['RouteTables'][0]['Routes'].insert(0,dict(DestinationCidrBlock=SOURCE+'/32',
                                                                    State='blackhole',GatewayId='local'))
    r=evaluate(config)
    assert r['request_status']=='CONDITIONAL_CANDIDATE' and r['response_status']=='BLOCKED'
    assert r['conditional_first_response_stop']=='PRIVATE_NAT_CLIENT_RETURN_ROUTE'
    assert step(r,'PRIVATE_NAT_CLIENT_INGRESS','response')['evaluation_mode']=='INDEPENDENT_CHECK'


def test_workspace_file_is_bound_and_changed_replay_rejected(workspace):
    raws=tuple(map(encode,nat_inventory()))
    nat=encode(sidecar(raws))
    params=dict(source_ip=SOURCE,destination_ip=DESTINATION,source_port=50000,destination_port=443,protocol='tcp')
    files={k:file_entry(k+'.json',v) for k,v in zip(('source_file','destination_file','tgw_file','private_nat'),(*raws,nat))}
    body=input_body(workspace,'tgw',params,files)
    res=analyze_workspace(workspace,body)
    evidence=res['scenario']['evidence_sha256']
    assert evidence['private_nat']==sha256(nat).hexdigest()
    assert res['view']['response']['status']=='CONDITIONAL_CANDIDATE'
    changed={**files,'private_nat':file_entry('private_nat.json',nat+b'\n')}
    with pytest.raises(ValueError,match='지문'):
        analyze_workspace(workspace,{**body,'files':changed,'replay_evidence':evidence})


@pytest.mark.parametrize('value',[1023,65536,True,'51001'])
def test_invalid_port_cannot_be_used_as_nat_translation(value):
    with pytest.raises(ValueError,match='Invalid private NAT hypothesis'):
        evaluate(port=value)


def test_direct_tgw_keeps_original_source_and_cannot_infer_nat():
    raws=tuple(map(encode,nat_inventory()))
    original=analyze_tgw_session(*raws,SOURCE,DESTINATION,50000,443)
    assert original['first_request_stop']=='SOURCE_VPC_ROUTE'
    assert 'translated_tuples' not in original


def test_single_tgw_wrong_attachment_is_not_promoted_by_independent_local_route():
    config=nat_inventory(chain=False)
    config[2]['route_exports'][0]['Routes'][0]['TransitGatewayAttachments'][0][
        'TransitGatewayAttachmentId']='tgw-attach-ffffffff'
    r=evaluate(config)
    assert r['first_request_stop']=='TGW_ROUTE'
    assert step(r,'TGW_ROUTE')['status']=='UNKNOWN'
    assert step(r,'DESTINATION_ATTACHMENT_LOCAL_ROUTE')['status']=='ALLOW_CANDIDATE'
    assert step(r,'DESTINATION_ATTACHMENT_LOCAL_ROUTE')['evaluation_mode']=='INDEPENDENT_CHECK'
