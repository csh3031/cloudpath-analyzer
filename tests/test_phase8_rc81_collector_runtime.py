import json
import os
import socket
import threading
import time
from hashlib import sha256

import pytest

from backend.aws.snapshot import OPERATIONS
from scripts import collector_adapter_contract as adapter
from scripts import collector_approval_authority as authority
from scripts import collector_authorization_contract as auth
from scripts import collector_plan as plan
from scripts import collector_runtime_pilot as pilot
from scripts import collector_session_contract as session
from scripts import collector_transport_contract as transport

ACCOUNT = '012345678901'
VPC = 'vpc-12345678'
ROLE = 'SyntheticCollector'
PEERS = (20002, 20003)
LEAK = 'synthetic-sensitive-marker'


def context(operations, *, attempts=None, now=None):
    now = int(time.time()) if now is None else now
    p = {'schema':plan.SCHEMA,'mode':'MOCK_ONLY','partition':'aws','account':ACCOUNT,
         'region':'ap-northeast-2','vpc_id':VPC,'operations':list(operations),
         'max_attempts':attempts or len(operations) + 2,'expires_at':now + 90}
    receipt = plan.record_mock_approval(p, plan.plan_digest(p), now - 1)
    policy = {'Version':'2012-10-17','Statement':[{'Effect':'Allow','Action':auth._actions(p),
              'Resource':'*','Condition':{'StringEquals':{'aws:RequestedRegion':p['region']}}}]}
    scope = {'plan':p,'receipt':receipt,'role':ROLE,'policy':policy,
             'confirmed_digest':auth.contract_digest(p,ROLE,policy),
             'transport_confirmed_digest':transport.contract_digest(p,ROLE,policy)}
    caller = {'mode':'MOCK_ONLY','account':ACCOUNT,'arn':f'arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/fixture'}
    lease = {'mode':'MOCK_ONLY','lease_id':'synthetic-run','issued_at':now - 1,'expires_at':now + 60,
             'source':'SYNTHETIC_METADATA_ONLY','refresh':False,'persist':False}
    return {'scope':scope,'scope_sha256':adapter.review_scope(scope)['scope_sha256'],
            'caller':caller,'lease':lease,'session_sha256':session.contract_digest(p,receipt,ROLE,policy,caller,lease)}


def page(group, rows, token=None):
    data = {group:rows,'Tags':[{'Value':LEAK}],'ResponseMetadata':{'Message':LEAK}}
    if token is not None:
        data['NextToken'] = token
    return json.dumps(data).encode()


def row(group, suffix='11111111'):
    if group == 'Vpcs':
        return {'VpcId':VPC,'CidrBlock':'10.0.0.0/16','Tags':[{'Value':LEAK}]}
    return {'VpcId':VPC,'SubnetId':'subnet-'+suffix,'CidrBlock':'10.0.1.0/24','UserData':LEAK}


def read_exact(conn, length):
    data = bytearray()
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


def read_request(conn):
    length, = pilot.FRAME_LENGTH.unpack(read_exact(conn, 4))
    return read_exact(conn, length)


def reply_bytes(request, body=b'', *, status=b'P', binding=None):
    binding = sha256(request).digest() if binding is None else binding
    payload = status + binding + body
    return pilot.FRAME_LENGTH.pack(len(payload)) + payload


def exercise(monkeypatch, ctx, callback, *, grant='CONSUMED', cancelled=None, peers=PEERS,
             altered_confirmation=False, verify_local=True):
    auth_worker, auth_peer = socket.socketpair()
    data_worker, data_peer = socket.socketpair()
    cancellation = cancelled if cancelled is not None else threading.Event()
    requests, grants, errors = [], [], []
    if verify_local:
        monkeypatch.setattr(pilot.execution, '_verified_peer',
                            lambda conn, uid: (conn is auth_worker and uid == PEERS[0]) or
                                              (conn is data_worker and uid == PEERS[1]))
    monkeypatch.setattr(pilot.os, 'geteuid', lambda: 20001)

    def consume(conn, uid, request):
        assert conn is auth_worker and uid == PEERS[0]
        grants.append(request)
        return grant

    monkeypatch.setattr(pilot.execution, '_consume', consume)

    def serve():
        with data_peer:
            data_peer.settimeout(4)
            try:
                while True:
                    try:
                        request = read_request(data_peer)
                    except EOFError:
                        break
                    requests.append(json.loads(request))
                    answer = callback(request, len(requests), cancellation)
                    if answer is None:
                        break
                    data_peer.sendall(answer)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as exc:
                errors.append(exc)

    thread = threading.Thread(target=serve,daemon=True)
    thread.start()
    confirm = '0'*64 if altered_confirmation else pilot.preview(ctx)['approval_sha256']
    with auth_peer:
        result = pilot.execute(ctx,confirm,auth_worker,data_worker,authority_uid=peers[0],
                               adapter_uid=peers[1],cancelled=cancellation)
        assert auth_peer.recv(1) == b''
    thread.join(4)
    assert not thread.is_alive() and not errors
    assert result['live_admission']=='DENIED' and result['actual_dispatch'] is False
    assert result['retry_permitted'] is False and LEAK not in str(result) and ACCOUNT not in str(result)
    return result, requests, grants


def test_new_approval_binds_scope_and_lease():
    a=context(['describe-vpcs'],now=1000)
    b=context(['describe-subnets'],now=1000)
    c=context(['describe-vpcs'],now=1001)
    identifiers=[pilot.preview(x)['approval_sha256'] for x in (a,b,c)]
    assert len(set(identifiers+[a['scope_sha256'],a['session_sha256']]))==5
    assert pilot.approval_request('ISSUE',a,identifiers[0])==authority.request_bytes('ISSUE',identifiers[0])
    assert pilot.approval_request('REVOKE',a,identifiers[0])==authority.request_bytes('REVOKE',identifiers[0])


@pytest.mark.parametrize('field',['scope_sha256','session_sha256','lease','caller','approval_mode'])
def test_context_tampering_is_rejected(field):
    ctx=context(['describe-vpcs'])
    if field=='lease':
        ctx['lease']['expires_at'] -= 1
    elif field=='caller':
        ctx['caller']['arn'] += '-other'
    elif field=='approval_mode':
        ctx['scope']['receipt']['mode']='LIVE'
    else:
        ctx[field]='0'*64
    with pytest.raises(plan.PlanError):
        pilot.preview(ctx)


@pytest.mark.parametrize('state',['DENIED','UNCERTAIN','PEER_UNVERIFIED'])
def test_no_adapter_bytes_after_unconfirmed_grant(monkeypatch,state):
    result, requests, grants=exercise(monkeypatch,context(['describe-vpcs']),
        lambda *_: pytest.fail('adapter contacted'),grant=state)
    assert result['stop']=='PILOT_GRANT_UNCONFIRMED' and result['authority_reply']==state
    assert requests==[] and len(grants)==1 and result['summary'] is None


@pytest.mark.parametrize('fault,stop',[
    ('confirmation','PILOT_CONFIRMATION_CHANGED'),('cancelled','PILOT_CANCELLED'),
    ('bad_role','PILOT_UID_ROLES'),('same_role','PILOT_UID_ROLES'),
    ('peer','PILOT_PEER_UNVERIFIED'),('expired','PILOT_LEASE_EXPIRED')])
def test_no_grant_or_adapter_data_before_admission(monkeypatch,fault,stop):
    now=int(time.time())
    ctx=context(['describe-vpcs'],now=now-100 if fault=='expired' else now)
    cancelled=threading.Event()
    if fault=='cancelled':
        cancelled.set()
    peers=(0,PEERS[1]) if fault=='bad_role' else (PEERS[0],PEERS[0]) if fault=='same_role' else PEERS
    result, requests, grants=exercise(monkeypatch,ctx,lambda *_: pytest.fail('adapter contacted'),
        cancelled=cancelled,peers=peers,altered_confirmation=fault=='confirmation',verify_local=fault!='peer')
    assert result['stop']==stop and result['summary'] is None and not requests and not grants


def test_full_scope_uses_offline_analysis_child(monkeypatch):
    ctx=context(OPERATIONS)

    def response(request, number, cancel):
        body=json.loads(request)
        op=body['request']['operation']
        group,_=OPERATIONS[op]
        rows=[row(group)] if group in ('Vpcs','Subnets') else []
        assert body['request']['account']==ACCOUNT and body['attempt']==number
        return reply_bytes(request,page(group,rows))

    result, requests, grants=exercise(monkeypatch,ctx,response)
    assert len(grants)==1 and [r['request']['operation'] for r in requests]==list(OPERATIONS)
    assert result['status']=='PILOT_COMPLETE' and result['stop'] is None
    assert result['summary']['observed_inventory'] is False
    assert result['summary']['analysis_restricted'] is True and result['summary']['resources']==2
    assert all(e['status']=='COMPLETE' for e in result['events'])
    assert VPC not in str(result)


def test_next_page_uses_only_previous_response_token(monkeypatch):
    ctx=context(['describe-subnets'])

    def response(request, number, cancel):
        raw=page('Subnets',[row('Subnets', '11111111' if number==1 else '22222222')], LEAK if number==1 else None)
        return reply_bytes(request,raw)

    result, requests, _=exercise(monkeypatch,ctx,response)
    assert result['status']=='PILOT_COMPLETE' and result['summary'] is None
    assert 'continuation' not in requests[0]['request']
    assert requests[1]['request']['continuation']==LEAK
    assert requests[1]['request']['filters']==[{'name':'vpc-id','values':[VPC]}]
    assert [e['status'] for e in result['events']]==['MORE','COMPLETE']


@pytest.mark.parametrize('failure,stop',[
    ('closed','PILOT_FRAME_INCOMPLETE'),('bad_length','PILOT_FRAME_LIMIT'),
    ('short','PILOT_FRAME_INCOMPLETE'),('denied','PILOT_QUERY_DENIED'),('error','PILOT_QUERY_FAILED'),
    ('mismatched_reply','PILOT_REPLY_MISMATCH'),('unexpected_group','MISSING_RESPONSE_GROUP'),
    ('outside_vpc','RESPONSE_SCOPE_MISMATCH'),('cancel','PILOT_CANCELLED'),
    ('bad_json','INVALID_RESPONSE_JSON')])
def test_reject_bad_page_without_running_other_operations(monkeypatch,failure,stop):
    ctx=context(['describe-vpcs','describe-subnets'])

    def response(request, number, cancel):
        assert number==1
        if failure=='closed':
            return None
        if failure=='bad_length':
            return pilot.FRAME_LENGTH.pack(pilot.REPLY_HEADER + pilot.MAX_BYTES + 1)
        if failure=='short':
            # Give the client a real readable partial frame, then close at EOF.
            return pilot.FRAME_LENGTH.pack(100)+b'P'
        if failure=='denied':
            return reply_bytes(request,status=b'D')
        if failure=='error':
            return reply_bytes(request,status=b'E',body=LEAK.encode())
        if failure=='mismatched_reply':
            return reply_bytes(request,page('Vpcs',[row('Vpcs')]),binding=b'0'*32)
        if failure=='unexpected_group':
            return reply_bytes(request,page('Subnets',[]))
        if failure=='outside_vpc':
            return reply_bytes(request,page('Vpcs',[row('Vpcs')|{'VpcId':'vpc-87654321'}]))
        if failure=='cancel':
            cancel.set()
            return None
        return reply_bytes(request,b'{')

    if failure=='short':
        def short_response(request, number, cancel):
            # Header declares a payload but this response supplies less. End the
            # synthetic run with a finite read deadline.
            return response(request,number,cancel)
        monkeypatch.setattr(pilot,'PAGE_DEADLINE_SECONDS',.2)
        response_handler=short_response
        stop='PILOT_PAGE_TIMEOUT'
    else:
        response_handler=response
    result, requests, grants=exercise(monkeypatch,ctx,response_handler)
    assert len(grants)==len(requests)==1
    assert result['stop']==stop and result['summary'] is None


@pytest.mark.parametrize('failure,stop',[
    ('duplicate','PILOT_DUPLICATE_RESOURCE'),
    ('repeated','PILOT_REPEATED_CONTINUATION'),
    ('budget','BUDGET_EXHAUSTED_OR_INVALID'),
    ('byte_limit','PILOT_RUN_BYTE_LIMIT'),
    ('node_limit','PILOT_RUN_NODE_LIMIT')])
def test_pagination_checks(monkeypatch,failure,stop):
    ctx=context(['describe-subnets'],attempts=1 if failure=='budget' else 3)
    if failure=='byte_limit':
        monkeypatch.setattr(pilot,'MAX_FIXTURE_BYTES',10)
    if failure=='node_limit':
        monkeypatch.setattr(pilot,'MAX_RUN_NODES',1)

    def response(request, number, cancel):
        v=row('Subnets','11111111' if number==1 or failure=='duplicate' else '22222222')
        token='test-next' if number==1 or failure=='repeated' else None
        return reply_bytes(request,page('Subnets',[v],token))

    result, requests, _=exercise(monkeypatch,ctx,response)
    assert result['stop']==stop and result['summary'] is None
    assert len(requests)==(2 if failure in ('duplicate','repeated') else 1)


def test_lease_expiry_during_read(monkeypatch):
    now=int(time.time())
    wall=[now]
    ctx=context(['describe-vpcs'],now=now)
    monkeypatch.setattr(pilot.time,'time',lambda:wall[0])

    def response(request, number, cancel):
        wall[0]=ctx['lease']['expires_at']
        return reply_bytes(request,page('Vpcs',[row('Vpcs')]))

    result,requests,_=exercise(monkeypatch,ctx,response)
    assert len(requests)==1 and result['stop']=='PILOT_LEASE_EXPIRED'
    assert result['summary'] is None


def test_cancel_while_waiting_for_adapter(monkeypatch):
    ctx=context(['describe-vpcs'])

    def response(request, number, cancel):
        cancel.set()
        # No reply. Hold the connection open until the worker stops waiting.
        threading.Event().wait(.15)
        return None

    result,requests,_=exercise(monkeypatch,ctx,response)
    assert len(requests)==1 and result['stop']=='PILOT_CANCELLED'


def test_peer_checks_real_kernel_uid():
    a,b=socket.socketpair()
    with a,b:
        uid=os.geteuid()
        assert pilot.execution._verified_peer(a,uid)
        assert not pilot.execution._verified_peer(a,uid+1)


def test_monotonic_deadline_survives_wall_clock_rollback(monkeypatch):
    wall, monotonic = [1000], [50.0]
    monkeypatch.setattr(pilot.time,'time',lambda:wall[0])
    monkeypatch.setattr(pilot.time,'monotonic',lambda:monotonic[0])
    window=pilot._Window({'issued_at':999,'expires_at':1005},threading.Event())
    wall[0],monotonic[0]=999,55.0
    with pytest.raises(plan.PlanError,match='PILOT_LEASE_EXPIRED'):
        window.check()


def test_cancel_during_analysis_discards_summary(monkeypatch):
    ctx=context(OPERATIONS)

    def response(request, number, cancel):
        op=json.loads(request)['request']['operation']
        group,_=OPERATIONS[op]
        return reply_bytes(request,page(group,[row(group)] if group=='Vpcs' else []))

    def cancelled_worker(raw, expected, cancel):
        cancel.set()
        return expected

    monkeypatch.setattr(pilot.analyzer,'_run_child',cancelled_worker)
    result,requests,_=exercise(monkeypatch,ctx,response)
    assert len(requests)==len(OPERATIONS) and result['summary'] is None
    assert result['stop']=='PILOT_CANCELLED'
