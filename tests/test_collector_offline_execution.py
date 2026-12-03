import os
import socket
import threading
import pytest
from scripts import collector_offline_execution as m
from scripts import collector_approval_authority as authority
from test_collector_adapter_contract import setup


def test_scope_denied_before_consumption(monkeypatch):
    f,s,d=setup(); a,b=socket.socketpair()
    monkeypatch.setattr(m.os,'geteuid',lambda: 1001)
    monkeypatch.setattr(m,'_consume',lambda *a: pytest.fail('must not consume'))
    try:
        out=m.execute(s,'0'*64,f,a,authority_uid=1002)
        assert out['status']=='OFFLINE_SCOPE_REJECTED' and b.recv(1)==b''
    finally: b.close()


@pytest.mark.parametrize('uid',[0,-1,True,1001,2**32-1,'1002'])
def test_bad_authority_uid(uid,monkeypatch):
    monkeypatch.setattr(m.os,'geteuid',lambda:1001)
    f,s,d=setup(); a,b=socket.socketpair()
    try:
        assert m.execute(s,d,f,a,authority_uid=uid)['status']=='OFFLINE_PEER_UNVERIFIED'
        assert b.recv(1)==b''
    finally:b.close()


@pytest.mark.parametrize('state',['DENIED','UNCERTAIN','PEER_UNVERIFIED','CONSUMED'])
def test_worker_flow(state,monkeypatch):
    f,s,d=setup(); calls=[];a,b=socket.socketpair()
    monkeypatch.setattr(m.os,'geteuid',lambda:1001)
    def exchange(conn,uid,req):
        calls.append(req);assert uid==1002;return state
    monkeypatch.setattr(m,'_consume',exchange)
    try:
        out=m.execute(s,d,f,a,authority_uid=1002)
        assert calls==[authority.request_bytes('CONSUME',d)]
        assert out['authority_reply']==state and out['retry_permitted'] is False
        assert out['live_admission']=='DENIED' and out['actual_dispatch'] is False
        assert out['private_data_returned'] is False
        assert (out['result'] is not None)==(state=='CONSUMED')
        if state=='CONSUMED': assert out['result']['scope_sha256']==d
        assert b.recv(1)==b''
    finally:b.close()


@pytest.mark.parametrize('kind',['cancel','missing','changed_scope'])
def test_consumed_invalid_result(kind,monkeypatch):
    f,s,d=setup();a,b=socket.socketpair();calls=[]
    if kind=='cancel': f['fixtures']['describe-subnets'][0]['cancelled']=True
    elif kind=='missing':f={}
    else:f['receipt']=dict(f['receipt'],approved_at=f['receipt']['approved_at']-1)
    monkeypatch.setattr(m.os,'geteuid',lambda:1001)
    def exchange(*args):calls.append(1);return 'CONSUMED'
    monkeypatch.setattr(m,'_consume',exchange)
    try:
        out=m.execute(s,d,f,a,authority_uid=1002)
        assert out['status']=='OFFLINE_CONSUMED_RESULT_REJECTED'
        assert out['result'] is None and calls==[1] and not out['retry_permitted']
    finally:b.close()


@pytest.mark.parametrize('reply,expected',[
    (authority.canonical({'status':'CONSUMED','live_admission':'DENIED'}),'CONSUMED'),
    (authority.canonical({'status':'DENIED','live_admission':'DENIED'}),'DENIED'),
    (b'', 'UNCERTAIN'), (b'x'*257,'UNCERTAIN'),
    (b'{"status":"CONSUMED","live_admission":"ALLOWED"}','UNCERTAIN'),
    (authority.canonical({'status':'CONSUMED','live_admission':'DENIED'})+b'\n','UNCERTAIN')])
def test_real_socket_framing(reply,expected):
    # Same-UID framing test only; public execute requires distinct UIDs.
    a,b=socket.socketpair(); received=[];req=authority.request_bytes('CONSUME','a'*64)
    def server():
        with b:
            while True:
                part=b.recv(1024)
                if not part:break
                received.append(part)
            b.sendall(reply)
    th=threading.Thread(target=server);th.start()
    with a:assert m._consume(a,os.geteuid(),req)==expected
    th.join(3);assert not th.is_alive() and b''.join(received)==req


def test_peer_mismatch_sends_nothing():
    a,b=socket.socketpair()
    with a,b:
        assert m._consume(a,os.geteuid()+1,b'request')=='PEER_UNVERIFIED'
        a.close();assert b.recv(1)==b''
