import concurrent.futures
import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from scripts import collector_approval_authority as m

pytestmark = pytest.mark.skipif(os.geteuid() == 0 or not hasattr(socket, 'SO_PEERCRED'), reason='nonroot Linux required')
JOB = 'a'*32
OTHER = 'b'*32

@pytest.fixture
def authority(tmp_path):
    p = tmp_path / 'authority'; p.mkdir(mode=0o700)
    roles = dict(zip(m.ROLES, [i for i in range(51001,51006) if i != os.geteuid()][:3]))
    m.initialize(p, roles)
    return p, roles


def call(authority, role, action, job=JOB):
    p,r=authority
    return m.transition(p,r,r[role],m.request_bytes(action,job))


def test_terminal_replay(authority):
    assert call(authority,'operator','ISSUE')=='READY'
    assert call(authority,'worker','CONSUME')=='CONSUMED'
    assert call(authority,'worker','CONSUME')=='DENIED'
    assert call(authority,'operator','ISSUE')=='DENIED'


def test_revocation(authority):
    assert call(authority,'operator','ISSUE')=='READY'
    assert call(authority,'operator','REVOKE')=='REVOKED'
    assert call(authority,'worker','CONSUME')=='DENIED'
    assert call(authority,'operator','ISSUE')=='DENIED'

@pytest.mark.parametrize('role,action', [('analyzer','ISSUE'),('analyzer','REVOKE'),('analyzer','CONSUME'),('worker','ISSUE'),('worker','REVOKE'),('operator','CONSUME')])
def test_role_denial(authority,role,action):
    if action!='ISSUE': assert call(authority,'operator','ISSUE')=='READY'
    assert call(authority,role,action)=='DENIED'


def test_unissued_denied(authority):
    assert call(authority,'worker','CONSUME')=='DENIED'


def test_changed_roles_denied(authority):
    p,r=authority
    alt=dict(r,operator=r['operator']+100)
    assert m.transition(p,alt,alt['operator'],m.request_bytes('ISSUE',JOB))=='DENIED'


def test_no_automatic_reinitialization(authority):
    p,r=authority
    (p/'authority.sqlite3').unlink()
    assert call(authority,'operator','ISSUE')=='DENIED'
    assert not list(p.iterdir())


def test_explicit_duplicate_init_denied(authority):
    p,r=authority
    with pytest.raises(ValueError): m.initialize(p,r)


def test_permissions(authority):
    p,r=authority
    (p/'authority.sqlite3').chmod(0o644)
    assert call(authority,'operator','ISSUE')=='DENIED'


def test_malformed_requests(authority):
    p,r=authority
    for raw in [b'{}',b'x'*1025,b'{"uid":1}',m.canonical({'action':'ISSUE','job':JOB,'digest':'0'*64}),m.request_bytes('ISSUE',JOB)+b'\n',b'\xff']:
        assert m.transition(p,r,r['operator'],raw)=='DENIED'


def test_race(authority):
    assert call(authority,'operator','ISSUE')=='READY'
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        a=pool.submit(call,authority,'operator','REVOKE'); b=pool.submit(call,authority,'worker','CONSUME')
        outcomes={a.result(),b.result()}
    assert outcomes in ({'REVOKED','DENIED'},{'CONSUMED','DENIED'})


def test_process_restart(authority):
    p,r=authority
    source=str(Path(m.__file__).resolve())
    code='import runpy,sys,json; m=runpy.run_path(sys.argv[1]); roles=json.loads(sys.argv[3]); print(m["transition"](sys.argv[2],roles,roles[sys.argv[4]],m["request_bytes"](sys.argv[5],sys.argv[6])))'
    def run(role,action,job):
        return subprocess.check_output([sys.executable,'-I','-c',code,source,str(p),json.dumps(r),role,action,job],text=True).strip()
    assert run('operator','ISSUE',JOB)=='READY'
    assert run('worker','CONSUME',JOB)=='CONSUMED'
    assert run('operator','ISSUE',OTHER)=='READY'
    assert run('operator','REVOKE',OTHER)=='REVOKED'
    assert run('worker','CONSUME',JOB)=='DENIED'
    assert run('worker','CONSUME',OTHER)=='DENIED'


def test_actual_peer_not_claimed_uid(authority):
    p,r=authority
    left,right=socket.socketpair()
    th=threading.Thread(target=m.handle_connection,args=(left,p,r)); th.start()
    right.sendall(m.request_bytes('ISSUE',JOB)); right.shutdown(socket.SHUT_WR)
    assert json.loads(right.recv(1024))=={'status':'DENIED','live_admission':'DENIED'}
    right.close(); th.join(3); assert not th.is_alive()
    assert call(authority,'operator','ISSUE')=='READY'
