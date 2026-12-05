"""Offline table-bound TGW Prefix List routing and independent return checks."""

from copy import deepcopy
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path

import pytest

from backend.aws.prefix_list_evidence import FORMAT
from backend.aws.peering_evidence import _timestamp
from backend.aws.tgw_evidence import trace_transit_gateway
from backend.aws.tgw_session_evidence import analyze_tgw_session
from backend.aws.tgw_web import analyze_tgw_upload
from test_h3_h4_tgw_peering_chain import (
    DESTINATION, SOURCE, chain_fixture, last_ingress_export, route,
)
from test_h3_h4_workspace import file_entry


SAMPLES = Path(__file__).resolve().parents[1] / 'samples/aws/phase7_demo'
PREFIX_ID = 'pl-00000001'


def single_fixture():
    return [json.loads((SAMPLES/f'tgw_{role}.json').read_bytes()) for role in
            ('source_policy_candidate','destination_policy_candidate','evidence')]


def encode(doc):
    return json.dumps(doc).encode()


def add_prefix(doc, export, index, cidrs, *, blackhole=False, pid=PREFIX_ID):
    claimed = export.get('prefix_list_export')
    if claimed is None:
        table = export['TransitGatewayRouteTableId']
        claimed = dict(complete=True,references=[],entries=dict(format=FORMAT, inventory_identity=table,
                       region=doc['region'],collected_at=doc['collected_at'],prefix_lists=[]))
        export['prefix_list_export'] = claimed
    att = doc['TransitGatewayVpcAttachments'][index]
    target = (None if blackhole else
              dict(TransitGatewayAttachmentId=att['TransitGatewayAttachmentId'],ResourceType='vpc',
                   ResourceId=att['VpcId']))
    ref = dict(PrefixListId=pid,TransitGatewayRouteTableId=export['TransitGatewayRouteTableId'],
               State='available',Blackhole=blackhole,TransitGatewayAttachment=target)
    row = dict(id=pid,kind='CUSTOMER_MANAGED',address_family='IPv4',state='modify-complete',
               version_before=3,version_after=3,entries_version=3,complete=True,entries=cidrs)
    claimed['references'].append(ref)
    claimed['entries']['prefix_lists'].append(row)
    return claimed, ref, row


def analyze(fixtures, *, session=False, **kwargs):
    originals = deepcopy(fixtures)
    raw = tuple(encode(doc) for doc in fixtures)
    if session:
        evaluated = analyze_tgw_session(*raw,SOURCE,DESTINATION,50000,443,**kwargs)
        result = evaluated['route']
    else:
        evaluated = result = trace_transit_gateway(*raw,SOURCE,DESTINATION,**kwargs)
    assert result['tgw_input_identity'].endswith(':'+sha256(raw[-1]).hexdigest())
    assert not result['live_observation']
    assert fixtures==originals
    return evaluated


@pytest.mark.parametrize('reverse',[False,True])
@pytest.mark.parametrize('mode',['single','chain','blackhole','empty','nonmatch','less_specific'])
def test_table_prefix_resolution_is_directional(reverse, mode):
    fixtures = chain_fixture() if mode=='chain' else single_fixture()
    tgw = fixtures[-1]
    i = int(reverse)
    export = (last_ingress_export(tgw,reverse=reverse) if mode=='chain' else tgw['route_exports'][i])
    address = SOURCE if reverse else DESTINATION
    cidrs = {'empty':[], 'nonmatch':['192.0.2.0/24'], 'less_specific':['0.0.0.0/0']}.get(
        mode,['10.0.0.0/8',address+'/32'])
    add_prefix(tgw,export,1-i,cidrs,blackhole=mode=='blackhole')
    result = analyze(fixtures,session=True)
    phase, other = ('response','request') if reverse else ('request','response')
    direction = result['route'][phase]
    selected = direction['tgw_route']['selected_route']
    assert result['route'][other]['tgw_route']['selected_route'].get('PrefixListId') is None
    if mode in ('empty','nonmatch','less_specific'):
        assert selected.get('PrefixListId') is None
    else:
        assert selected['DestinationCidrBlock']==address+'/32'
        assert selected['PrefixListId']==PREFIX_ID and selected['prefix_list_version']==3
    assert direction['status']==('BLOCKED' if mode=='blackhole' else 'TGW_ROUTE_CANDIDATE')
    if mode == 'blackhole':
        assert result[phase+'_status']=='BLOCKED'
        assert result['first_request_stop' if not reverse else 'conditional_first_response_stop'] is not None
    if mode == 'chain':
        assert len(direction['gateway_hops'])==3
        assert direction['gateway_hops'][-1]['route_evidence']['selected_route']==selected
    assert any('table-bound IPv4 customer-managed' in line for line in result['route']['limitations'])
    assert not any('no TGW-table prefix list' in line for line in result['route']['limitations'])


@pytest.mark.parametrize('mode',['cidr_tie','list_tie'])
def test_unknown_equal_priority_with_prefix_list(mode):
    fixtures = chain_fixture()
    tgw = fixtures[-1]
    export = last_ingress_export(tgw)
    cidrs = ['10.1.0.0/16'] if mode=='cidr_tie' else [DESTINATION+'/32']
    add_prefix(tgw,export,1,cidrs)
    if mode=='list_tie':
        add_prefix(tgw,export,1,cidrs,blackhole=True,pid='pl-00000002')
    result = analyze(fixtures)
    assert result['request']['reason']=='TGW_EQUAL_PREFIX_PRIORITY_UNSUPPORTED'
    assert result['request_status']=='UNKNOWN'
    assert result['response_status']=='TGW_ROUTE_CANDIDATE'


@pytest.mark.parametrize(('fault','reason'), [
    ('incomplete_export','TGW_PREFIX_LIST_EXPORT_INCOMPLETE'),
    ('missing_entries','TGW_PREFIX_LIST_EVIDENCE_MISSING'),
    ('extra_list','TGW_PREFIX_LIST_EVIDENCE_MISSING'),
    ('wrong_table','PREFIX_LIST_INVENTORY_IDENTITY_MISMATCH'),
    ('wrong_region','PREFIX_LIST_REGION_MISMATCH'),
    ('stale','PREFIX_LIST_SNAPSHOT_TIME_GAP'),
    ('pending','TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'),
    ('reference_other_table','TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'),
    ('reference_other_attachment','TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'),
    ('wrong_attached_vpc','TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'),
    ('attached_blackhole','TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'),
    ('wrong_resource_type','TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'),
    ('unsupported_profile','TGW_PREFIX_LIST_PROFILE_UNSUPPORTED'),
    ('incomplete_list','PREFIX_LIST_ENTRIES_INCOMPLETE'),
    ('unsupported_family','PREFIX_LIST_PROFILE_UNSUPPORTED'),
    ('moved_list','PREFIX_LIST_VERSION_UNCONFIRMED'),
    ('invalid_cidr','PREFIX_LIST_CIDRS_INVALID'),
])
def test_uncertain_table_prefix_does_not_fall_back(fault,reason):
    fixtures = single_fixture()
    doc = fixtures[-1]
    export = doc['route_exports'][0]
    claimed,ref,row = add_prefix(doc,export,1,[DESTINATION+'/32'])
    if fault=='incomplete_export':
        claimed['complete']=False
    elif fault=='missing_entries':
        claimed['entries']=None
    elif fault=='extra_list':
        claimed['entries']['prefix_lists'].append(dict(row,id='pl-00000002'))
    elif fault=='wrong_table':
        claimed['entries']['inventory_identity']=doc['route_exports'][1]['TransitGatewayRouteTableId']
    elif fault=='wrong_region':
        claimed['entries']['region']='us-east-1'
    elif fault=='stale':
        claimed['entries']['collected_at']=(_timestamp(doc['collected_at'])+timedelta(seconds=301)).isoformat()
    elif fault=='pending':
        ref['State']='modifying'
    elif fault=='reference_other_table':
        ref['TransitGatewayRouteTableId']=doc['route_exports'][1]['TransitGatewayRouteTableId']
    elif fault=='reference_other_attachment':
        ref['TransitGatewayAttachment']['TransitGatewayAttachmentId']='tgw-attach-ffffffff'
    elif fault=='wrong_attached_vpc':
        ref['TransitGatewayAttachment']['ResourceId']='vpc-ffffffff'
    elif fault=='attached_blackhole':
        ref['Blackhole']=True
    elif fault=='wrong_resource_type':
        ref['TransitGatewayAttachment']['ResourceType']='peering'
    elif fault=='unsupported_profile':
        claimed['entries']['format']='cloudpath-aws-prefix-lists-v2'
    elif fault=='incomplete_list':
        row['complete']=False
    elif fault=='unsupported_family':
        row['address_family']='IPv6'
    elif fault=='moved_list':
        row['version_after']=4
    else:
        row['entries']=['10.1.2.10/24']
    result = analyze(fixtures)
    assert result['request']['reason']==reason
    assert result['request_status']=='UNKNOWN'
    assert result['response_status']=='TGW_ROUTE_CANDIDATE'


def test_old_route_rows_cannot_claim_prefix_membership():
    fixtures = single_fixture()
    doc = fixtures[-1]
    export = doc['route_exports'][0]
    add_prefix(doc,export,1,[DESTINATION+'/32'])
    export['Routes'].append(dict(route(DESTINATION+'/32','tgw-attach-22222222'),PrefixListId=PREFIX_ID))
    assert analyze(fixtures)['request']['reason']=='TGW_DESTINATION_UNRESOLVED'


def test_cross_source_clock_window_with_vpc_prefix_evidence():
    fixtures = single_fixture()
    doc = fixtures[-1]
    claimed,_,row = add_prefix(doc,doc['route_exports'][0],1,[DESTINATION+'/32'])
    center = _timestamp(doc['collected_at'])
    claimed['entries']['collected_at'] = (center+timedelta(seconds=150)).isoformat()
    source = fixtures[0]
    vpc_claim = dict(format=FORMAT, region=doc['region'],
        inventory_identity='sha256-aws-v1:'+sha256(encode(source)).hexdigest(),
        collected_at=(center-timedelta(seconds=150)).isoformat(),
        prefix_lists=[dict(row,id='pl-00000002')])
    accepted = analyze(fixtures,source_prefix_list_raw=encode(vpc_claim))
    assert accepted['request_status']=='TGW_ROUTE_CANDIDATE'
    assert accepted['prefix_list_evidence']['source']['status']=='NORMALIZED_EVIDENCE_CANDIDATE'
    vpc_claim['collected_at'] = (center-timedelta(seconds=151)).isoformat()
    rejected = analyze(fixtures,source_prefix_list_raw=encode(vpc_claim))
    assert rejected['request']['reason']=='PREFIX_LIST_SNAPSHOT_TIME_GAP'
    assert rejected['response_status']=='TGW_ROUTE_CANDIDATE'


@pytest.mark.parametrize('change',['version','cidrs'])
def test_same_list_in_two_tables_requires_same_version_and_networks(change):
    fixtures = single_fixture()
    doc = fixtures[-1]
    add_prefix(doc,doc['route_exports'][0],1,[DESTINATION+'/32',SOURCE+'/32'])
    _,_,second = add_prefix(doc,doc['route_exports'][1],0,[SOURCE+'/32',DESTINATION+'/32'])
    agreed = analyze(fixtures)
    assert agreed['request_status']==agreed['response_status']=='TGW_ROUTE_CANDIDATE'
    if change=='version':
        second.update(version_before=4,version_after=4,entries_version=4)
    else:
        second['entries'] = [SOURCE+'/32']
    conflict = analyze(fixtures)
    assert conflict['request']['reason']==conflict['response']['reason']=='TGW_PREFIX_LIST_EVIDENCE_CONFLICT'


def test_existing_web_accepts_table_prefix_evidence():
    source, destination, doc = single_fixture()
    add_prefix(doc,doc['route_exports'][0],1,[DESTINATION+'/32'])
    data = dict(input_identity='active',source_file=file_entry('source.json',encode(source)),
                destination_file=file_entry('destination.json',encode(destination)),
                tgw_file=file_entry('tgw.json',encode(doc)),source_ip=SOURCE,destination_ip=DESTINATION,
                source_port=50000,destination_port=443,protocol='tcp')
    result = analyze_tgw_upload(data,'active')['result']
    assert result['route']['request']['tgw_route']['selected_route']['PrefixListId']==PREFIX_ID
