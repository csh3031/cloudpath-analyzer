import json
from pathlib import Path
import pytest
from backend.aws.peering_session_evidence import analyze_peering_session

BASE=Path(__file__).resolve().parents[1]/'samples/aws/phase7_demo'

@pytest.fixture
def inputs():
    return [json.loads((BASE/n).read_text()) for n in ('peering_source_policy_candidate.json','peering_destination_policy_candidate.json','peering_connections.json')]

def run(items,ports=(50000,443),ips=('10.0.1.10','10.1.2.10')):
    return analyze_peering_session(*(json.dumps(x).encode() for x in items),*ips,*ports)

def acl(items,side):
    return items[side]['inventory']['NetworkAcls'][0]['Entries']

def sg(items,side):
    return items[side]['inventory']['SecurityGroups'][0]

def row(result,stage,direction='request'):
    return next(x for x in result[direction] if x['stage']==stage)

def deny(items,side,egress,port,peer):
    acl(items,side).append(dict(RuleNumber=50,Protocol='6',RuleAction='deny',Egress=egress,CidrBlock=peer,PortRange={'From':port,'To':port}))

def test_candidate(inputs):
    r=run(inputs)
    assert r['request_status']==r['response_status']=='CONDITIONAL_CANDIDATE'
    assert r['session_status']=='UNKNOWN' and not r['live_observation']
    assert r['first_request_stop'] is None
    assert all(x['evaluation_mode']=='PREDICTED_PATH' for x in r['request'])
    assert all(x['evaluation_mode']=='CONDITIONAL_CHECK' for x in r['response'])
    assert r['route']['policy_status']=='NOT_EVALUATED'

def test_original_blocks(inputs):
    inputs[:2]=[json.loads((BASE/f'peering_{s}.json').read_text()) for s in ('source','destination')]
    r=run(inputs)
    assert r['route']['status']=='BIDIRECTIONAL_ROUTE_CANDIDATE'
    assert r['first_request_stop']=='SOURCE_NACL_EGRESS' and r['session_status']=='BLOCKED'
    assert r['response_status']=='NOT_EVALUATED'
    assert all(x['evaluation_mode']=='INDEPENDENT_CHECK' for x in r['response'])

def test_source_sg_block(inputs):
    sg(inputs,0)['IpPermissionsEgress']=[]
    r=run(inputs)
    assert r['first_request_stop']=='SOURCE_SG_EGRESS'
    assert row(r,'PEERING_ROUTE')['evaluation_mode']=='INDEPENDENT_CHECK'

def test_destination_sg_block(inputs):
    sg(inputs,1)['IpPermissions']=[]
    assert run(inputs)['first_request_stop']=='DESTINATION_SG_INGRESS'

@pytest.mark.parametrize('side,egress,stage,peer',[(0,True,'SOURCE_NACL_EGRESS','10.1.0.0/16'),(1,False,'DESTINATION_NACL_INGRESS','10.0.0.0/16')])
def test_request_nacl_deny(inputs,side,egress,stage,peer):
    deny(inputs,side,egress,443,peer)
    r=run(inputs)
    assert r['first_request_stop']==stage and row(r,stage)['rule_number']==50

@pytest.mark.parametrize('side,egress,stage,peer',[(1,True,'SOURCE_NACL_EGRESS','10.0.0.0/16'),(0,False,'DESTINATION_NACL_INGRESS','10.1.0.0/16')])
def test_reply_port_deny(inputs,side,egress,stage,peer):
    deny(inputs,side,egress,50000,peer)
    r=run(inputs)
    assert r['request_status']=='CONDITIONAL_CANDIDATE' and r['response_status']=='BLOCKED'
    assert r['conditional_first_response_stop']==stage and r['session_status']=='UNKNOWN'

def test_reply_stateful(inputs):
    sg(inputs,0)['IpPermissions']=[];sg(inputs,1)['IpPermissionsEgress']=[]
    r=run(inputs)
    assert row(r,'SOURCE_SG_EGRESS','response')['status']=='CONDITIONAL'
    assert row(r,'DESTINATION_SG_INGRESS','response')['status']=='CONDITIONAL'
    assert r['response_status']=='CONDITIONAL_CANDIDATE'

@pytest.mark.parametrize('side',[0,1])
def test_blackhole(inputs,side):
    inputs[side]['inventory']['RouteTables'][0]['Routes'][-1]['State']='blackhole'
    r=run(inputs)
    assert r[['request_status','response_status'][side]]=='BLOCKED'
    assert r['session_status']==('BLOCKED' if side==0 else 'UNKNOWN')

@pytest.mark.parametrize('side',[0,1])
def test_wrong_route(inputs,side):
    inputs[side]['inventory']['RouteTables'][0]['Routes'][-1]['VpcPeeringConnectionId']='pcx-11111111'
    r=run(inputs)
    assert r[['request_status','response_status'][side]]=='UNKNOWN'
    assert r['session_status']=='UNKNOWN'

@pytest.mark.parametrize('kind',['UserIdGroupPairs','PrefixListIds'])
def test_unresolved_sg(inputs,kind):
    rule=sg(inputs,1)['IpPermissions'][0];rule.pop('IpRanges')
    rule[kind]=[{'GroupId':'sg-12345678'}] if kind=='UserIdGroupPairs' else [{'PrefixListId':'pl-12345678'}]
    r=run(inputs)
    assert r['request_status']=='UNKNOWN' and r['first_request_stop']=='DESTINATION_SG_INGRESS'
    assert r['response_status']=='NOT_EVALUATED'

def test_unknown_then_independent_block(inputs):
    sg(inputs,0)['IpPermissionsEgress']=[dict(IpProtocol='-1',UserIdGroupPairs=[{'GroupId':'sg-aaaaaaaa'}])]
    deny(inputs,0,True,443,'10.1.0.0/16')
    r=run(inputs)
    assert r['request_status']=='UNKNOWN' and r['first_request_stop']=='SOURCE_SG_EGRESS'
    assert row(r,'SOURCE_NACL_EGRESS')['status']=='BLOCKED' and row(r,'SOURCE_NACL_EGRESS')['evaluation_mode']=='INDEPENDENT_CHECK'

def test_scope_inactive(inputs):
    inputs[2]['VpcPeeringConnections'][0]['Status']['Code']='deleted'
    r=run(inputs)
    assert r['first_request_stop']=='PEERING_SCOPE' and not r['response']

def test_scope_gap(inputs):
    inputs[2]['collected_at']='2026-11-25T11:05:01+00:00'
    assert run(inputs)['request'][0]['reason']=='SNAPSHOT_TIME_GAP'

def test_scope_endpoint(inputs):
    assert run(inputs,ips=('10.0.1.99','10.1.2.10'))['first_request_stop']=='PEERING_SCOPE'

def test_missing_acl(inputs):
    inputs[0]['inventory']['NetworkAcls'][0]['Associations']=[]
    assert run(inputs)['first_request_stop']=='SOURCE_NACL_EGRESS'

def test_vpc_evidence_scoped(inputs):
    r=run(inputs)
    assert row(r,'SOURCE_NACL_EGRESS')['vpc_id']=='vpc-12345678'
    assert row(r,'DESTINATION_NACL_INGRESS')['vpc_id']=='vpc-aaaaaaaa'
    assert row(r,'SOURCE_NACL_EGRESS','response')['vpc_id']=='vpc-aaaaaaaa'

def test_wrong_destination_port(inputs):
    assert run(inputs,ports=(50000,80))['first_request_stop']=='DESTINATION_SG_INGRESS'

@pytest.mark.parametrize('ports',[(0,443),(50000,65536),(True,443)])
def test_invalid_ports(inputs,ports):
    with pytest.raises(ValueError,match='TCP ports'): run(inputs,ports=ports)

def test_reverse(inputs):
    r=run([inputs[1],inputs[0],inputs[2]],ips=('10.1.2.10','10.0.1.10'))
    assert r['request_status']==r['response_status']=='CONDITIONAL_CANDIDATE'

# H1g: separately bound reference metadata. Synthetic, not live AWS evidence.
def reference_case(items):
    from backend.aws.peering_evidence import _load
    import hashlib
    link=items[2]['VpcPeeringConnections'][0]
    link['RequesterVpcInfo']['OwnerId']='111111111111'
    link['AccepterVpcInfo']['OwnerId']='222222222222'
    sg(items,0)['IpPermissionsEgress']=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,UserIdGroupPairs=[dict(GroupId='sg-aaaaaaaa')])]
    sg(items,1)['IpPermissions']=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,UserIdGroupPairs=[dict(GroupId='sg-12345678')])]
    raw=[json.dumps(x).encode() for x in items]
    evidence=dict(format='cloudpath-peering-sg-references-v1',source_input_identity=_load(raw[0])[0],destination_input_identity=_load(raw[1])[0],peering_input_identity='sha256-peering-v1:'+hashlib.sha256(raw[2]).hexdigest(),region=items[0]['region'],collected_at=items[2]['collected_at'],records=[])
    for side,g,owner,ref,remote,vpc,direction in [('source','sg-12345678','111111111111','sg-aaaaaaaa','222222222222','vpc-aaaaaaaa','egress'),('destination','sg-aaaaaaaa','222222222222','sg-12345678','111111111111','vpc-12345678','ingress')]:
        evidence['records'].append(dict(side=side,group_id=g,group_owner_id=owner,direction=direction,rule_index=0,pair_index=0,referenced_group_id=ref,referenced_group_owner_id=remote,referenced_vpc_id=vpc,peering_id='pcx-abcdef12',peering_status='active'))
    return raw,evidence


def ref_run(raw,evidence,**kwargs):
    return analyze_peering_session(*raw,'10.0.1.10','10.1.2.10',50000,443,sg_reference_raw=json.dumps(evidence).encode() if evidence is not None else None,**kwargs)


def test_h1g_both_reference_directions(inputs):
    raw,e=reference_case(inputs); r=ref_run(raw,e)
    assert r['request_status']==r['response_status']=='CONDITIONAL_CANDIDATE'
    assert r['session_status']=='UNKNOWN' and not r['live_observation']
    for stage,ref in [('SOURCE_SG_EGRESS','sg-aaaaaaaa'),('DESTINATION_SG_INGRESS','sg-12345678')]:
        x=row(r,stage); assert x['reason']=='MATCHING_DIRECT_PEERING_SG_REFERENCE' and x['referenced_group_id']==ref
        assert x['reference_pair_index']==0 and x['reference_evidence_identity']==r['sg_reference_evidence']['input_identity']
    assert r['sg_reference_evidence']['matched_records']==2
    assert '111111111111' not in json.dumps(r) and '222222222222' not in json.dumps(r)


def test_h1g_absent_reference_metadata(inputs):
    raw,e=reference_case(inputs);r=ref_run(raw,None)
    assert r['first_request_stop']=='SOURCE_SG_EGRESS' and r['request_status']=='UNKNOWN'
    assert 'sg_reference_evidence' not in r


@pytest.mark.parametrize('key,val',[('source_input_identity','wrong'),('destination_input_identity','wrong'),('peering_input_identity','wrong'),('region','us-east-1'),('collected_at','2026-11-25T11:05:01+00:00')])
def test_h1g_bad_binding(inputs,key,val):
    raw,e=reference_case(inputs);e[key]=val;r=ref_run(raw,e)
    assert r['request_status']=='UNKNOWN' and r['sg_reference_evidence']['status']=='UNRESOLVED'


@pytest.mark.parametrize('key,val',[('group_owner_id','999999999999'),('referenced_group_owner_id','999999999999'),('referenced_vpc_id','vpc-bbbbbbbb'),('peering_id','pcx-11111111'),('peering_status','deleted'),('rule_index',1),('pair_index',1),('referenced_group_id','sg-99999999'),('direction','ingress')])
def test_h1g_bad_record(inputs,key,val):
    raw,e=reference_case(inputs);e['records'][0][key]=val;r=ref_run(raw,e)
    assert r['first_request_stop']=='SOURCE_SG_EGRESS' and r['request_status']=='UNKNOWN'
    assert row(r,'DESTINATION_SG_INGRESS')['status']=='ALLOW_CANDIDATE' and row(r,'DESTINATION_SG_INGRESS')['evaluation_mode']=='INDEPENDENT_CHECK'


def test_h1g_duplicate_record(inputs):
    raw,e=reference_case(inputs);e['records'].append(dict(e['records'][0]))
    with pytest.raises(ValueError,match='Duplicate'):ref_run(raw,e)


def test_h1g_bad_index_type(inputs):
    raw,e=reference_case(inputs);e['records'][0]['rule_index']=True
    with pytest.raises(ValueError,match='Invalid'):ref_run(raw,e)


def rebind(raw,e,items):
    from backend.aws.peering_evidence import _load
    import hashlib
    raw[:]=[json.dumps(x).encode() for x in items]
    e.update(source_input_identity=_load(raw[0])[0],destination_input_identity=_load(raw[1])[0],peering_input_identity='sha256-peering-v1:'+hashlib.sha256(raw[2]).hexdigest())


def test_h1g_missing_link_owner(inputs):
    raw,e=reference_case(inputs);del inputs[2]['VpcPeeringConnections'][0]['RequesterVpcInfo']['OwnerId'];rebind(raw,e,inputs)
    assert ref_run(raw,e)['sg_reference_evidence']['reason']=='PEERING_OWNER_UNCONFIRMED'


@pytest.mark.parametrize('change',['wrong_route','blackhole','propagation'])
def test_h1g_non_direct_no_reference_match(inputs,change):
    raw,e=reference_case(inputs);t=inputs[0]['inventory']['RouteTables'][0]
    if change=='wrong_route':t['Routes'][-1]['VpcPeeringConnectionId']='pcx-11111111'
    elif change=='blackhole':t['Routes'][-1]['State']='blackhole'
    else:t['PropagatingVgws']=[{'GatewayId':'vgw-12345678'}]
    rebind(raw,e,inputs);r=ref_run(raw,e)
    assert r['request_status']=='UNKNOWN' and r['session_status']=='UNKNOWN'
    assert row(r,'SOURCE_SG_EGRESS')['status']=='UNKNOWN' and row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'


def test_h1g_reverse_blackhole_independent(inputs):
    raw,e=reference_case(inputs);inputs[1]['inventory']['RouteTables'][0]['Routes'][-1]['State']='blackhole';rebind(raw,e,inputs)
    r=ref_run(raw,e);assert r['request_status']=='CONDITIONAL_CANDIDATE' and r['response_status']=='BLOCKED' and r['session_status']=='UNKNOWN'


def test_h1g_peer_not_member(inputs):
    import copy
    raw,e=reference_case(inputs);g=copy.deepcopy(sg(inputs,1));g['GroupId']='sg-bbbbbbbb';inputs[1]['inventory']['SecurityGroups'].append(g)
    sg(inputs,0)['IpPermissionsEgress'][0]['UserIdGroupPairs'][0]['GroupId']='sg-bbbbbbbb';e['records'][0]['referenced_group_id']='sg-bbbbbbbb';rebind(raw,e,inputs)
    r=ref_run(raw,e);assert r['first_request_stop']=='SOURCE_SG_EGRESS' and r['request_status']=='UNKNOWN'


def test_h1g_port_mismatch(inputs):
    raw,e=reference_case(inputs);r=analyze_peering_session(*raw,'10.0.1.10','10.1.2.10',50000,80,sg_reference_raw=json.dumps(e).encode())
    assert r['first_request_stop']=='SOURCE_SG_EGRESS' and r['request_status']=='BLOCKED'


def test_h1g_time_window_includes_prefix_lists(inputs):
    raw,e=reference_case(inputs);e['collected_at']='2026-11-25T10:57:00+00:00'
    pl=dict(format='cloudpath-aws-prefix-lists-v1',inventory_identity=e['source_input_identity'],region=e['region'],collected_at='2026-11-25T11:03:00+00:00',prefix_lists=[])
    r=ref_run(raw,e,source_prefix_list_raw=json.dumps(pl).encode());assert r['sg_reference_evidence']['reason']=='PEERING_SG_REFERENCE_TIME_GAP'


def test_h1g_same_account(inputs):
    raw,e=reference_case(inputs);inputs[2]['VpcPeeringConnections'][0]['AccepterVpcInfo']['OwnerId']='111111111111'
    for x in e['records']:x['group_owner_id']=x['referenced_group_owner_id']='111111111111'
    rebind(raw,e,inputs);assert ref_run(raw,e)['request_status']=='CONDITIONAL_CANDIDATE'
