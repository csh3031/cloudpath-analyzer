"""Development candidate: independent successor routes are not device forwarding."""
from copy import deepcopy
import json
import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.tgw_session_evidence import analyze_tgw_session
from backend.iac.path_workspace import TEXT_KO
from test_h3_h4_tgw_peering_chain import chain_fixture, encode, SOURCE, DESTINATION
from test_h3_h4_tgw_table_prefix_list import single_fixture


def fixture(chain, reverse, layer, kind='NetworkInterfaceId', fault=None):
    data = chain_fixture() if chain else single_fixture()
    index = int(reverse) if layer == 'source' else 1-int(reverse)
    inv = data[index]['inventory']
    address = SOURCE if reverse else DESTINATION
    # An extra primary, single-ENI EC2 in a separate synthetic subnet.
    vpc=inv['Vpcs'][0]['VpcId']; base='10.0' if index==0 else '10.1'
    subnet='subnet-eeeeeeee'; eni='eni-eeeeeeee'; instance='i-eeeeeeee'; table='rtb-eeeeeeee'
    ep=deepcopy(inv['NetworkInterfaces'][0]); ep.update(NetworkInterfaceId=eni,SubnetId=subnet,
        PrivateIpAddress=base+'.9.10',PrivateIpAddresses=[{'PrivateIpAddress':base+'.9.10'}],Attachment={'InstanceId':instance,'DeviceIndex':0})
    row=deepcopy(inv['Reservations'][0]['Instances'][0]); row.update(InstanceId=instance,SubnetId=subnet,
        PrivateIpAddress=ep['PrivateIpAddress'],NetworkInterfaces=[{'NetworkInterfaceId':eni}])
    inv['Subnets'].append(dict(SubnetId=subnet,VpcId=vpc,CidrBlock=base+'.9.0/24',State='available'))
    inv['NetworkInterfaces'].append(ep); inv['Reservations'][0]['Instances'].append(row)
    next_table=deepcopy(inv['RouteTables'][0]); next_table.update(RouteTableId=table,Associations=[dict(
        RouteTableAssociationId='rtbassoc-eeeeeeee',SubnetId=subnet,Main=False,AssociationState={'State':'associated'})])
    inv['RouteTables'].append(next_table)
    target={'NetworkInterfaceId':eni,'InstanceId':instance,'VpcEndpointId':'vpce-eeeeeeee'}[kind]
    inv['RouteTables'][0]['Routes'].append(dict(DestinationCidrBlock=address+'/32',State='active',**{kind:target}))
    if fault=='blackhole': next_table['Routes'].append(dict(DestinationCidrBlock=address+'/32',State='blackhole',GatewayId='local'))
    if fault=='cycle': next_table['Routes'].append(dict(DestinationCidrBlock=address+'/32',State='active',**{kind:target}))
    if fault=='propagation': next_table['PropagatingVgws']=[{'GatewayId':'vgw-eeeeeeee'}]
    if fault=='stopped': row['State']['Name']='stopped'
    if fault=='missing': inv['NetworkInterfaces'].pop(); inv['Reservations'][0]['Instances'].pop()
    return data


def evaluate(data):
    before=deepcopy(data)
    result=analyze_tgw_session(*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000,443)
    assert data==before and result['live_observation'] is False
    return result


def continuation(r, reverse, layer):
    direction='response' if reverse else 'request'
    stage='SOURCE_VPC_ROUTE' if layer=='source' else 'DESTINATION_ATTACHMENT_LOCAL_ROUTE'
    row=next(x for x in r[direction] if x['stage']==stage)
    assert row['status']=='UNKNOWN'
    assert r[direction+'_status']=='UNKNOWN'
    assert r['conditional_first_response_stop' if reverse else 'first_request_stop']==stage
    extra=row['middlebox_continuation']
    assert extra['status']=='UNKNOWN' and extra['forwarding_status']=='NOT_EVALUATED'
    assert extra['evaluation_mode']=='INDEPENDENT_CHECK' and extra['live_observation'] is False
    view=describe_path('tgw',r)
    found=next(x for x in view[direction]['checks'] if x['stage']==stage)['middlebox_continuation']
    assert found['reason']==extra['reason'] and found['evaluation_mode']=='INDEPENDENT_CHECK'
    return extra


@pytest.mark.parametrize('chain',[False,True])
@pytest.mark.parametrize('reverse',[False,True])
@pytest.mark.parametrize('layer',['source','destination'])
@pytest.mark.parametrize('kind',['NetworkInterfaceId','InstanceId'])
def test_independent_next_route_does_not_certify_device_forwarding(chain,reverse,layer,kind):
    # The selected /32 applies to this direction only.
    r=evaluate(fixture(chain,reverse,layer,kind))
    extra=continuation(r,reverse,layer)
    assert extra['endpoint']['eni_id']=='eni-eeeeeeee'
    assert extra['next_route']['route_table_id']=='rtb-eeeeeeee'
    assert extra['next_route']['status']=='ACTIVE_ROUTE_CANDIDATE'
    assert extra['reason']=='MIDDLEBOX_FORWARDING_EVIDENCE_REQUIRED'


@pytest.mark.parametrize('fault,reason,status',[('blackhole','MIDDLEBOX_FORWARDING_EVIDENCE_REQUIRED','BLOCKED'),('cycle','MIDDLEBOX_REPEATED_TARGET','ACTIVE_ROUTE_CANDIDATE'),('propagation','MIDDLEBOX_FORWARDING_EVIDENCE_REQUIRED','UNKNOWN'),('stopped','MIDDLEBOX_TARGET_UNCONFIRMED',None),('missing','MIDDLEBOX_TARGET_UNCONFIRMED',None)])
def test_unusable_independent_route_does_not_override_first_unknown(fault,reason,status):
    extra=continuation(evaluate(fixture(False,False,'source',fault=fault)),False,'source')
    assert extra['reason']==reason
    assert (extra['next_route'] or {}).get('status')==status


def test_vpc_endpoint_is_not_inferred_from_ec2_inventory():
    extra=continuation(evaluate(fixture(False,False,'source',kind='VpcEndpointId')),False,'source')
    assert extra['reason']=='MIDDLEBOX_ENDPOINT_FORWARDING_UNCONFIRMED'
    assert extra['next_route'] is None


def test_workspace_displays_independent_successor_without_success_claim():
    from test_h3_h4_workspace_input_lifecycle import run
    view=describe_path('tgw',evaluate(fixture(False,False,'source')))
    actual=run('''
context.labels=LABELS;
const parent=node('div');checkTable(parent,REQUEST,'요청');
function texts(n){if(typeof n==='string')return [n];return [n.textContent,...n.children.flatMap(texts)];}
console.log(JSON.stringify(texts(parent)));
'''.replace('REQUEST',json.dumps(view['request'],ensure_ascii=False)).replace('LABELS',json.dumps(TEXT_KO,ensure_ascii=False)))
    assert '중간장비 후속 라우트 · 독립 검사' in actual
    assert 'rtb-eeeeeeee' in actual
    assert TEXT_KO['MIDDLEBOX_FORWARDING_EVIDENCE_REQUIRED'] in actual


def submitted_evidence(data, *, reverse=False, layer='source'):
    from hashlib import sha256

    hashes = {k: sha256(encode(doc)).hexdigest()
              for k, doc in zip(('source_file', 'destination_file', 'tgw_file'), data, strict=True)}
    hashes.update(dict.fromkeys(('source_prefix_list', 'destination_prefix_list', 'sg_reference', 'private_nat'), '0' * 64))
    return dict(format='cloudpath-middlebox-evidence-v1', input_sha256=hashes,
                flow=dict(source_ip=SOURCE, destination_ip=DESTINATION, source_port=50000,
                          destination_port=443, protocol='tcp'),
                checks=[dict(direction='response' if reverse else 'request', layer=layer,
                             eni_id='eni-eeeeeeee', source_dest_check=False, os_forwarding=True,
                             policy_allows_flow=True)])


@pytest.mark.parametrize('reverse,layer', [(False, 'source'), (True, 'destination')])
@pytest.mark.parametrize('case,reason,status', [
    ('allow', 'MIDDLEBOX_ASSERTION_CONDITIONAL', 'CONDITIONAL_CANDIDATE'),
    ('blackhole', 'MIDDLEBOX_ASSERTION_CONDITIONAL', 'CONDITIONAL_CANDIDATE'),
    ('check', 'MIDDLEBOX_ASSERTION_BLOCKED', 'BLOCK_CANDIDATE'),
    ('os', 'MIDDLEBOX_ASSERTION_BLOCKED', 'BLOCK_CANDIDATE'),
    ('policy', 'MIDDLEBOX_ASSERTION_BLOCKED', 'BLOCK_CANDIDATE'),
    ('missing', 'MIDDLEBOX_EVIDENCE_MISSING', 'UNKNOWN'),
    ('incomplete', 'MIDDLEBOX_EVIDENCE_INCOMPLETE', 'UNKNOWN'),
    ('conflict', 'MIDDLEBOX_EVIDENCE_CONFLICT', 'UNKNOWN'),
    ('different_eni', 'MIDDLEBOX_EVIDENCE_CONFLICT', 'UNKNOWN'),
    ('flow', 'MIDDLEBOX_EVIDENCE_BINDING_MISMATCH', 'UNKNOWN'),
    ('snapshot', 'MIDDLEBOX_EVIDENCE_BINDING_MISMATCH', 'UNKNOWN'),
])
def test_explicit_forwarding_assertions_are_directional_and_independent(reverse, layer, case, reason, status):
    data = fixture(reverse, reverse, layer, fault='blackhole' if case == 'blackhole' else None)
    doc = submitted_evidence(data, reverse=reverse, layer=layer)
    row = doc['checks'][0]
    if case == 'check':
        row.update(source_dest_check=True)
    elif case == 'os':
        row.update(os_forwarding=False)
    elif case == 'policy':
        row.update(policy_allows_flow=False)
    elif case == 'missing':
        row.update(direction='request' if reverse else 'response')
    elif case == 'incomplete':
        row.update(policy_allows_flow=None)
    elif case == 'conflict':
        doc['checks'].append(dict(row, os_forwarding=False))
    elif case == 'different_eni':
        row.update(eni_id='eni-aaaaaaaa')
    elif case == 'flow':
        doc['flow']['destination_port'] = 444
    elif case == 'snapshot':
        doc['input_sha256']['source_file'] = '0' * 64

    before = deepcopy((data, doc))
    result = analyze_tgw_session(*(encode(d) for d in data), SOURCE, DESTINATION, 50000, 443,
                                 middlebox_raw=encode(doc))
    direction = 'response' if reverse else 'request'
    stage = 'SOURCE_VPC_ROUTE' if layer == 'source' else 'DESTINATION_ATTACHMENT_LOCAL_ROUTE'
    view = describe_path('tgw', result)[direction]
    extra = next(r['middlebox_continuation'] for r in view['checks'] if r['stage'] == stage)
    assert extra['forwarding_evidence']['reason'] == reason
    assert extra['forwarding_status'] == status
    assert extra['next_route']['status'] == ('BLOCKED' if case == 'blackhole' else 'ACTIVE_ROUTE_CANDIDATE')
    assert extra['evaluation_mode'] == 'INDEPENDENT_CHECK'
    assert view['first_stop'] == stage and view['status'] == 'UNKNOWN'
    assert (data, doc) == before


@pytest.mark.parametrize('invalid', ['integer', 'overflow', 'extra_field', 'duplicate_json'])
def test_invalid_middlebox_evidence_is_rejected(invalid):
    data = fixture(False, False, 'source')
    doc = submitted_evidence(data)
    if invalid == 'integer':
        doc['checks'][0]['source_dest_check'] = 0
    elif invalid == 'overflow':
        doc['checks'] *= 17
    elif invalid == 'extra_field':
        doc['checks'][0]['command'] = 'unused'
    raw = encode(doc) if invalid != 'duplicate_json' else b'{"format":1,"format":2}'
    with pytest.raises(ValueError):
        analyze_tgw_session(*(encode(d) for d in data), SOURCE, DESTINATION, 50000, 443,
                            middlebox_raw=raw)


def test_middlebox_json_reaches_engine_through_tgw_upload():
    from base64 import b64encode

    from backend.aws.tgw_web import analyze_tgw_upload
    from backend.iac.path_workspace import MODES

    data = fixture(False, False, 'source')
    doc = submitted_evidence(data)
    files = {k: dict(name=f'{k}.json', content_base64=b64encode(encode(value)).decode())
             for k, value in zip(('source_file', 'destination_file', 'tgw_file', 'middlebox'),
                                 (*data, doc), strict=True)}
    result = analyze_tgw_upload({**doc['flow'], **files, 'input_identity': 'scope'}, 'scope')['result']
    assert 'middlebox' in MODES['tgw']['optional_files']
    check = next(r for r in result['request'] if r['stage'] == 'SOURCE_VPC_ROUTE')
    assert check['middlebox_continuation']['forwarding_status'] == 'CONDITIONAL_CANDIDATE'
