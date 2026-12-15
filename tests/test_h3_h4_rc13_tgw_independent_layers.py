"""RC13: offline route evidence stays independent of previous path failure."""
from copy import deepcopy
import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.tgw_session_evidence import analyze_tgw_session
from backend.iac.path_workspace import TEXT_KO
from test_h3_h4_tgw_peering_chain import chain_fixture, encode, SOURCE, DESTINATION, last_ingress_export, route
from test_h3_h4_tgw_table_prefix_list import single_fixture


def evaluate(data):
    original = deepcopy(data)
    result = analyze_tgw_session(*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443)
    assert data == original
    assert result['session_status'] in ('UNKNOWN', 'BLOCKED')
    assert not result['live_observation']
    return result


def row(result, direction, stage):
    return next(r for r in result[direction] if r['stage'] == stage)


@pytest.mark.parametrize('chain', [False, True])
@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('target', ['NetworkInterfaceId', 'VpcEndpointId', 'InstanceId', 'blackhole'])
def test_source_route_limit_preserves_independent_gateway_and_local(chain, reverse, target):
    data = chain_fixture() if chain else single_fixture()
    index = int(reverse)
    direction = 'response' if reverse else 'request'
    address = SOURCE if reverse else DESTINATION
    tables = data[index]['inventory']['RouteTables']
    selection = {'NetworkInterfaceId': 'eni-12345678', 'VpcEndpointId': 'vpce-12345678', 'InstanceId': 'i-12345678'}
    tables[0]['Routes'].append(dict(DestinationCidrBlock=address+'/32', State='blackhole' if target=='blackhole' else 'active',
                                   **({'GatewayId':'local'} if target=='blackhole' else {target:selection[target]})))
    result = evaluate(data)
    blocked = target=='blackhole'
    stop = 'conditional_first_response_stop' if reverse else 'first_request_stop'
    assert result[stop] == 'SOURCE_VPC_ROUTE'
    assert result[direction+'_status'] == ('BLOCKED' if blocked else 'UNKNOWN')
    route_evidence = result['route'][direction]
    assert route_evidence['source_gateway_confirmed'] is False
    assert route_evidence['tgw_target_confirmed'] is True
    assert row(result,direction,'SOURCE_VPC_ROUTE')['status'] == ('BLOCKED' if blocked else 'UNKNOWN')
    gateway = row(result,direction,'TGW_ROUTE_HOP_1' if chain else 'TGW_ROUTE')
    local = row(result,direction,'DESTINATION_ATTACHMENT_LOCAL_ROUTE')
    assert all(r['status']=='ALLOW_CANDIDATE' and r['evaluation_mode']=='INDEPENDENT_CHECK' for r in (gateway,local))
    if not reverse:
        assert result['response_status']=='NOT_EVALUATED'
        assert all(r['evaluation_mode']=='INDEPENDENT_CHECK' for r in result['response'])
    view = describe_path('tgw',result)
    assert view[direction]['first_stop']=='SOURCE_VPC_ROUTE'
    assert any(r['stage']==local['stage'] and r['evaluation_mode']=='INDEPENDENT_CHECK' for r in view[direction]['checks'])


@pytest.mark.parametrize('chain', [False, True])
@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('fault', ['blackhole','wrong_attachment','partial_export'])
def test_gateway_failure_retains_valid_source_and_local(chain, reverse, fault):
    data = chain_fixture() if chain else single_fixture()
    export = last_ingress_export(data[2],reverse=reverse) if chain else data[2]['route_exports'][int(reverse)]
    if fault=='blackhole':
        export['Routes']=[route((SOURCE if reverse else DESTINATION)+'/32',None,state='blackhole')]
    elif fault=='wrong_attachment':
        export['Routes'][0]['TransitGatewayAttachments'][0]['TransitGatewayAttachmentId']='tgw-attach-ffffffff'
    else:
        export['complete']=False
    result=evaluate(data)
    direction='response' if reverse else 'request'
    stop='conditional_first_response_stop' if reverse else 'first_request_stop'
    stage='TGW_ROUTE_HOP_3' if chain else 'TGW_ROUTE'
    assert result[stop]==stage
    assert result[direction+'_status']==('BLOCKED' if fault=='blackhole' else 'UNKNOWN')
    assert row(result,direction,'SOURCE_VPC_ROUTE')['status']=='ALLOW_CANDIDATE'
    local=row(result,direction,'DESTINATION_ATTACHMENT_LOCAL_ROUTE')
    assert local['status']=='ALLOW_CANDIDATE' and local['evaluation_mode']=='INDEPENDENT_CHECK'
    assert result['route'][direction]['tgw_target_confirmed'] is False


@pytest.mark.parametrize('chain', [False, True])
@pytest.mark.parametrize('reverse', [False, True])
def test_destination_middlebox_remains_unknown(chain, reverse):
    data=chain_fixture() if chain else single_fixture()
    data[0 if reverse else 1]['inventory']['RouteTables'][0]['Routes'].append(
        dict(DestinationCidrBlock=(SOURCE if reverse else DESTINATION)+'/32',State='active',NetworkInterfaceId='eni-12345678'))
    r=evaluate(data)
    direction='response' if reverse else 'request'
    stop='conditional_first_response_stop' if reverse else 'first_request_stop'
    assert r[stop]=='DESTINATION_ATTACHMENT_LOCAL_ROUTE'
    local=row(r,direction,'DESTINATION_ATTACHMENT_LOCAL_ROUTE')
    assert local['status']=='UNKNOWN' and local['reason']=='DESTINATION_ATTACHMENT_LOCAL_ROUTE_NOT_CONFIRMED'
    assert local['route_evidence']['selected_route']['NetworkInterfaceId']=='eni-12345678'
    assert r['route'][direction]['tgw_target_confirmed'] is True
    assert '중간장비' in TEXT_KO[local['reason']]


def test_independent_missing_association_has_own_reason():
    data=single_fixture()
    data[0]['inventory']['RouteTables'][0]['Routes'].append(dict(DestinationCidrBlock=DESTINATION+'/32',State='active',NetworkInterfaceId='eni-12345678'))
    data[2]['TransitGatewayVpcAttachments'][0]['Association']['State']='associating'
    r=evaluate(data)
    assert r['first_request_stop']=='SOURCE_VPC_ROUTE'
    assert row(r,'request','TGW_ROUTE')['reason']=='TGW_ASSOCIATION_NOT_CONFIRMED'
    assert row(r,'request','TGW_ROUTE')['evaluation_mode']=='INDEPENDENT_CHECK'


@pytest.mark.parametrize('chain',[False,True])
def test_uncollected_propagation_cannot_be_counted_as_valid_route(chain):
    data=chain_fixture() if chain else single_fixture()
    data[0]['inventory']['RouteTables'][0]['PropagatingVgws']=[{'GatewayId':'vgw-12345678'}]
    r=evaluate(data)
    assert r['first_request_stop']=='SOURCE_VPC_ROUTE'
    assert r['route']['request']['reason']=='ROUTE_PROPAGATION_NOT_IN_SCOPE'
    assert row(r,'request','SOURCE_VPC_ROUTE')['reason']=='ROUTE_PROPAGATION_NOT_IN_SCOPE'
    assert row(r,'request','DESTINATION_ATTACHMENT_LOCAL_ROUTE')['status']=='ALLOW_CANDIDATE'


@pytest.mark.parametrize('chain',[False,True])
def test_independent_blackhole_cannot_override_first_unknown(chain):
    data=chain_fixture() if chain else single_fixture()
    data[0]['inventory']['RouteTables'][0]['Routes'].append(dict(DestinationCidrBlock=DESTINATION+'/32',State='active',NetworkInterfaceId='eni-12345678'))
    export=last_ingress_export(data[2]) if chain else data[2]['route_exports'][0]
    export['Routes']=[route(DESTINATION+'/32',None,state='blackhole')]
    r=evaluate(data)
    assert r['first_request_stop']=='SOURCE_VPC_ROUTE'
    assert r['request_status']=='UNKNOWN' and r['session_status']=='UNKNOWN'
    assert row(r,'request','TGW_ROUTE_HOP_3' if chain else 'TGW_ROUTE')['status']=='BLOCKED'
    assert row(r,'request','TGW_ROUTE_HOP_3' if chain else 'TGW_ROUTE')['evaluation_mode']=='INDEPENDENT_CHECK'


def test_same_subnet_attachment_nacl_skip_requires_local_delivery():
    data=single_fixture()
    data[1]['inventory']['RouteTables'][0]['Routes'].append(dict(DestinationCidrBlock=DESTINATION+'/32',State='active',NetworkInterfaceId='eni-12345678'))
    r=evaluate(data)
    for stage in ('DESTINATION_ATTACHMENT_NACL_EGRESS','DESTINATION_WORKLOAD_NACL_INGRESS'):
        check=row(r,'request',stage)
        assert check['status']=='UNKNOWN' and check['evaluation_mode']=='INDEPENDENT_CHECK'
        assert check['reason']=='TGW_SAME_SUBNET_NACL_APPLICABILITY_UNCONFIRMED'
    assert r['first_request_stop']=='DESTINATION_ATTACHMENT_LOCAL_ROUTE'


def test_workspace_shows_route_table_and_directional_diagnostics():
    import json
    from test_h3_h4_workspace_input_lifecycle import run
    data=single_fixture()
    data[0]['inventory']['RouteTables'][0]['Routes'].append(dict(DestinationCidrBlock=DESTINATION+'/32',State='active',NetworkInterfaceId='eni-12345678'))
    view=describe_path('tgw',evaluate(data))
    actual=run('''
context.labels=LABELS;
const parent=node('div');checkTable(parent,REQUEST,'요청');
function texts(n){if(typeof n==='string')return [n];return [n.textContent,...n.children.flatMap(texts)];}
console.log(JSON.stringify(texts(parent)));
'''.replace('REQUEST',json.dumps(view['request'],ensure_ascii=False)).replace('LABELS',json.dumps(TEXT_KO,ensure_ascii=False)))
    assert TEXT_KO['SOURCE_ROUTE_NOT_SELECTED_TGW'] in actual
    assert TEXT_KO['SOURCE_VPC_ROUTE'] in actual
    assert TEXT_KO['DESTINATION_ATTACHMENT_LOCAL_ROUTE'] in actual
    assert TEXT_KO['INDEPENDENT_CHECK'] in actual
    assert 'rtb-12345678' in actual and 'rtb-aaaaaaaa' in actual
