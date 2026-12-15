import json
import socket
import threading
from hashlib import sha256

import pytest

from backend.aws.snapshot import OPERATIONS
from scripts import collector_approval_authority as authority
from scripts import collector_runtime_pilot as pilot
from scripts import collector_offline_execution as execution
from scripts import collector_sdk_fixture as sdk
from scripts.collector_plan import PlanError
from test_phase8_rc81_collector_runtime import ACCOUNT, VPC, context, read_exact, row

TOKEN = 'opaque+token/='
MARKER = 'synthetic-private-value'


def request(operation, continuation=None):
    result = {'mode':'MOCK_ONLY','operation':operation,'region':'ap-northeast-2','account':ACCOUNT,
              'filters':[{'name':OPERATIONS[operation][1],'values':[VPC]}]}
    if continuation is not None:
        result['continuation'] = continuation
    return result


def fixture_codec(parsed=None, *, wire_update=None):
    codec = sdk.SdkModelCodec.__new__(sdk.SdkModelCodec)
    codec._model = type('FixtureModel',(),{'operation_model':lambda self,action:action})()
    codec._parse = lambda response, shape: parsed
    seen = []

    def serialize(params, action):
        if type(action) is not str:
            action = action.name
        seen.append((params,action))
        filter_key = 'Filter' if action=='DescribeNatGateways' else 'Filters'
        param = params[filter_key][0]
        result = {'method':'POST','url_path':'/','query_string':'',
                  'body':{'Action':action,'Version':'2016-11-15',
                          'Filter.1.Name':param['Name'],'Filter.1.Value.1':param['Values'][0]}}
        if 'NextToken' in params:
            result['body']['NextToken']=params['NextToken']
        if wire_update is not None:
            wire_update(result)
        return result

    codec._serialize = serialize
    return codec,seen


def parser_codec(parsed):
    codec,seen = fixture_codec(parsed)
    codec._model = type('FixtureModel',(),{
        'operation_model':lambda self, action:type('Shape',(),{'name':action,'output_shape':action})()})()
    return codec,seen


def xml(action, body=b''):
    return (f'<{action}Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">'.encode()
            + body + f'</{action}Response>'.encode())


@pytest.mark.parametrize('operation',OPERATIONS)
@pytest.mark.parametrize('token',[None,TOKEN])
def test_existing_allowlist_serializes_fixed_action_and_filter(operation,token):
    p=context([operation])['scope']['plan']
    codec,seen=fixture_codec()
    outbound=codec.request(p,operation,request(operation,token),token)
    args,action=seen[0]
    assert outbound['endpoint']=='https://ec2.ap-northeast-2.amazonaws.com'
    assert outbound['operation']==action and action.startswith('Describe')
    assert ('Filter' if action=='DescribeNatGateways' else 'Filters') in args
    assert ('NextToken' in args)==(token is not None)
    if token is not None:
        assert outbound['form']['NextToken']==token


@pytest.mark.parametrize('alteration,code',[
    ('account','MOCK_REQUEST_SCOPE'),('region','MOCK_REQUEST_SCOPE'),('vpc','MOCK_REQUEST_FILTER'),
    ('mode','MOCK_REQUEST_SCOPE'),('smuggled_option','MOCK_REQUEST_SHAPE'),
    ('untrusted_token','MOCK_REQUEST_CONTINUATION'),('nonvisible_token','SDK_CONTINUATION')])
def test_scope_rejected_before_serialization(alteration,code):
    operation='describe-vpcs'
    ctx=context([operation])
    codec,seen=fixture_codec()
    wanted=TOKEN
    body=request(operation,TOKEN)
    if alteration=='account':
        body['account']='000000000000'
    elif alteration=='region':
        body['region']='us-east-1'
    elif alteration=='vpc':
        body['filters'][0]['values']=['vpc-87654321']
    elif alteration=='mode':
        body['mode']='LIVE'
    elif alteration=='smuggled_option':
        body['MaxResults']=999
    elif alteration=='untrusted_token':
        body['continuation']='stale'
    else:
        wanted=body['continuation']='line\nbreak'
    with pytest.raises(PlanError,match=code):
        codec.request(ctx['scope']['plan'],operation,body,wanted)
    assert not seen


@pytest.mark.parametrize('unexpected',['action','filter','next_token','method','path','query'])
def test_reject_sdk_wire_shape_drift(unexpected):
    operation='describe-nat-gateways'
    def change(result):
        if unexpected in ('method','path','query'):
            key={'method':'method','path':'url_path','query':'query_string'}[unexpected]
            result[key]='unexpected'
        else:
            key={'action':'Action','filter':'Filter.1.Value.1','next_token':'NextToken'}[unexpected]
            result['body'][key]='unexpected'
    codec,_=fixture_codec(wire_update=change)
    with pytest.raises(PlanError,match='SDK_WIRE_SCOPE'):
        codec.request(context([operation])['scope']['plan'],operation,request(operation),None)


def test_response_discards_sdk_metadata_and_non_allowlisted_fields():
    codec,_=parser_codec({'Vpcs':[row('Vpcs')|{'Tags':[{'Value':MARKER}],'OwnerId':ACCOUNT}],
                           'ResponseMetadata':{'RequestId':MARKER},'NextToken':TOKEN})
    p=context(['describe-vpcs'])['scope']['plan']
    result=codec.response(p,'describe-vpcs',200,xml('DescribeVpcs'))
    assert result=={'Vpcs':[{'VpcId':VPC,'CidrBlock':'10.0.0.0/16'}],'NextToken':TOKEN}
    assert MARKER not in str(result) and ACCOUNT not in str(result)


@pytest.mark.parametrize('case,code',[
    ('denied','SDK_QUERY_DENIED'),('redirect','SDK_QUERY_FAILED'),('ambiguous_status','SDK_RESPONSE_SCOPE'),
    ('too_large','SDK_RESPONSE_SIZE'),('doctype','SDK_XML_MARKUP'),('other_action','SDK_XML_ROOT'),
    ('other_namespace','SDK_XML_ROOT'),('bad_xml','SDK_RESPONSE_PARSE'),('wrong_group','SDK_RESPONSE_GROUP'),
    ('wrong_vpc','RESPONSE_SCOPE_MISMATCH'),('bad_token','SDK_CONTINUATION')])
def test_response_rejects_non_admitted_inputs(case,code):
    status=200; raw=xml('DescribeVpcs'); values={'Vpcs':[row('Vpcs')]}
    if case=='denied':
        status=403
    elif case=='redirect':
        status=302
    elif case=='ambiguous_status':
        status='200'
    elif case=='too_large':
        raw=b'a'*(sdk.MAX_BYTES+1)
    elif case=='doctype':
        raw=b'<!DOCTYPE x SYSTEM "file:///nonexistent">' + raw
    elif case=='other_action':
        raw=xml('DescribeSubnets')
    elif case=='other_namespace':
        raw=raw.replace(b'ec2.amazonaws.com',b'localhost')
    elif case=='bad_xml':
        raw=b'<not closed'
    elif case=='wrong_group':
        values={'Subnets':[]}
    elif case=='wrong_vpc':
        values['Vpcs'][0]['VpcId']='vpc-87654321'
    elif case=='bad_token':
        values['NextToken']=' '
    codec,_=parser_codec(values)
    with pytest.raises(PlanError,match=code):
        codec.response(context(['describe-vpcs'])['scope']['plan'],'describe-vpcs',status,raw)


def exercise_peer(monkeypatch,ctx,fixtures,frames,*,confirmed=None,wrong_uid=False):
    planned=pilot.preview(ctx)['approval_sha256']
    client,conn=socket.socketpair()
    monkeypatch.setattr(sdk.os,'geteuid',lambda:20501)
    if not wrong_uid:
        monkeypatch.setattr(execution,'_verified_peer',lambda sock,uid: sock is conn and uid==20502)
    replies=[]; outcomes=[]
    thread=threading.Thread(target=lambda:outcomes.append(sdk.serve_fixture(
        ctx,confirmed if confirmed is not None else planned,fixtures,conn,worker_uid=20502,cancelled=threading.Event())),
        daemon=True)
    thread.start()
    with client:
        client.settimeout(4)
        for count,body in enumerate(frames,1):
            frame={'schema':pilot.SCHEMA,'approval_sha256':planned,'attempt':count,'request':body}
            raw=authority.canonical(frame)
            client.sendall(pilot.FRAME_LENGTH.pack(len(raw))+raw)
            try:
                size,=pilot.FRAME_LENGTH.unpack(read_exact(client,4))
            except EOFError:
                break
            response=read_exact(client,size)
            assert response[1:pilot.REPLY_HEADER]==sha256(raw).digest()
            replies.append((response[:1],response[pilot.REPLY_HEADER:]))
    thread.join(4)
    assert not thread.is_alive() and len(outcomes)==1
    assert outcomes[0]['actual_dispatch'] is False and MARKER not in str(outcomes[0])
    return outcomes[0],replies


def setup_fake_parser(monkeypatch):
    codec,seen=parser_codec(None)
    def parse(response, action):
        if action=='DescribeVpcs':
            return {'Vpcs':[row('Vpcs')],'NextToken':TOKEN} if b'first' in response['body'] else {'Vpcs':[]}
        return {'Subnets':[row('Subnets')],'ResponseMetadata':{'RequestId':MARKER}}
    codec._parse=parse
    monkeypatch.setattr(sdk,'SdkModelCodec',lambda:codec)
    return seen


def test_page_peer_enforces_order_and_continuation(monkeypatch):
    seen=setup_fake_parser(monkeypatch)
    ctx=context(['describe-vpcs','describe-subnets'])
    fixtures={'describe-vpcs':[(200,xml('DescribeVpcs',b'<first/>')),(200,xml('DescribeVpcs'))],
              'describe-subnets':[(200,xml('DescribeSubnets'))]}
    report,replies=exercise_peer(monkeypatch,ctx,fixtures,[request('describe-vpcs'),
                       request('describe-vpcs',TOKEN),request('describe-subnets')])
    assert report['status']=='SDK_FIXTURE_COMPLETE' and report['requests']==3
    assert report['completed_operations']==2
    assert [r[0] for r in replies]==[b'P']*3 and MARKER not in str(replies)
    assert json.loads(replies[0][1])['NextToken']==TOKEN
    assert seen[1][0]['NextToken']==TOKEN


@pytest.mark.parametrize('kind,stop',[('operation','MOCK_REQUEST_SCOPE'),('token','MOCK_REQUEST_CONTINUATION'),
                                     ('unauthorized','SDK_QUERY_DENIED'),('premature','SDK_FIXTURE_CHAIN')])
def test_peer_closes_without_next_response_after_error(monkeypatch,kind,stop):
    seen=setup_fake_parser(monkeypatch)
    ctx=context(['describe-vpcs','describe-subnets'])
    fixtures={'describe-vpcs':[(200,xml('DescribeVpcs',b'<first/>')),(200,xml('DescribeVpcs'))],
              'describe-subnets':[(200,xml('DescribeSubnets'))]}
    frames=[request('describe-vpcs'),request('describe-vpcs',TOKEN)]
    if kind=='operation':
        frames=[request('describe-subnets')]
    elif kind=='token':
        frames[1]['continuation']='changed'
    elif kind=='unauthorized':
        fixtures['describe-vpcs']=[(403,b'forbidden')]
        frames=frames[:1]
    else:
        fixtures['describe-vpcs']=fixtures['describe-vpcs'][:1]
        frames=frames[:1]
    report,replies=exercise_peer(monkeypatch,ctx,fixtures,frames)
    assert report['status']=='SDK_FIXTURE_STOPPED' and report['stop']==stop
    assert report['completed_operations']==0
    assert len(seen)==(0 if kind=='operation' else 1)
    assert [r[0] for r in replies]==([b'P'] if kind=='token' else [b'D'] if kind=='unauthorized' else [])


@pytest.mark.parametrize('kind,stop',[('uid','SDK_WORKER_UNVERIFIED'),('approval','SDK_APPROVAL_MISMATCH'),
                                     ('fixture','SDK_FIXTURE_OPERATIONS')])
def test_peer_rejects_before_model_import(monkeypatch,kind,stop):
    monkeypatch.setattr(sdk,'SdkModelCodec',lambda:pytest.fail('must not load SDK'))
    ctx=context(['describe-vpcs'])
    fixture={'describe-vpcs':[(200,xml('DescribeVpcs'))]} if kind!='fixture' else {}
    report,replies=exercise_peer(monkeypatch,ctx,fixture,[],
                                confirmed='0'*64 if kind=='approval' else None,wrong_uid=kind=='uid')
    assert report['stop']==stop and report['requests']==0 and not replies
