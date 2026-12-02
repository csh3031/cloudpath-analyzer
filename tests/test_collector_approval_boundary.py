import importlib.util
import json
import os
from pathlib import Path
import pytest
from scripts import collector_approval_boundary as boundary

JOB='a'*32
OTHER='b'*32
@pytest.fixture
def worker(tmp_path):
    ns={'__name__':'offline_test','SOURCE':boundary.WORKER}; exec(boundary.WORKER,ns)
    tmp_path.chmod(0o700)
    return ns,tmp_path

def test_full_worker(worker):
    n,p=worker; r=n['run'](p,JOB,OTHER); assert set(r)==boundary.CHECKS and all(r.values())

@pytest.mark.parametrize('action',['CONSUME','REVOKE','ISSUE'])
def test_wrong_digest(worker,action):
    n,p=worker; assert n['record'](p,JOB,'f'*64,action)=='DENIED'; assert not (p/(JOB+'.json')).exists()

@pytest.mark.parametrize('action',['CONSUME','REVOKE'])
def test_missing(worker,action):
    n,p=worker; assert n['record'](p,JOB,n['plan_digest'](JOB),action)=='DENIED'

@pytest.mark.parametrize('action,expected',[('CONSUME','CONSUMED'),('REVOKE','REVOKED')])
def test_terminal(worker,action,expected):
    n,p=worker; d=n['plan_digest'](JOB); assert n['record'](p,JOB,d,'ISSUE')=='READY'; assert n['child_transition'](p,JOB,d,action)==expected
    for a in ('ISSUE','REVOKE','CONSUME'): assert n['record'](p,JOB,d,a)=='DENIED'

@pytest.mark.parametrize('raw',[b'{}',b'null',b'[]',b'broken',b' '*2050])
def test_corrupt(worker,raw):
    n,p=worker; f=p/(JOB+'.json'); f.write_bytes(raw); f.chmod(0o600)
    with pytest.raises((ValueError,TypeError)): n['record'](p,JOB,n['plan_digest'](JOB),'CONSUME')
    assert f.read_bytes()==raw

@pytest.mark.parametrize('mode',[0o755,0o770,0o777])
def test_unsafe_directory(worker,mode):
    n,p=worker; p.chmod(mode)
    with pytest.raises(ValueError): n['record'](p,JOB,n['plan_digest'](JOB),'ISSUE')

def test_symlink_record(worker):
    n,p=worker; f=p/'other'; f.write_text('untouched'); (p/(JOB+'.json')).symlink_to(f)
    with pytest.raises(OSError): n['record'](p,JOB,n['plan_digest'](JOB),'ISSUE')
    assert f.read_text()=='untouched'

def test_symlink_lock(worker):
    n,p=worker; f=p/'other'; f.write_text('untouched'); (p/'lock').symlink_to(f)
    with pytest.raises(OSError): n['record'](p,JOB,n['plan_digest'](JOB),'ISSUE')
    assert f.read_text()=='untouched'

@pytest.mark.parametrize('job,other',[('',OTHER),('../x',OTHER),(JOB,JOB),(JOB,'--shell'),(None,OTHER)])
def test_command_rejects(job,other):
    with pytest.raises(ValueError): boundary.command(job,other)

def test_command_fixed():
    c=boundary.command(JOB,OTHER); assert c[:4]==['/usr/bin/sudo','-k','--','/usr/bin/systemd-run']; assert c[-2:]==[JOB,OTHER]
    for p in ('DynamicUser=yes','PrivateNetwork=yes','RuntimeDirectoryMode=0700','RuntimeDirectoryPreserve=no','NoNewPrivileges=yes'):
        assert '--property='+p in c

def valid():
    w={'uid':123,'pid':42,'netns':555,'checks':{k:True for k in boundary.CHECKS}}
    o={'MainPID':'42','DynamicUser':'yes','PrivateNetwork':'yes','ActiveState':'active','RuntimeDirectory':'cloudpath-approval-'+JOB,'RuntimeDirectoryPreserve':'no'}
    return w,o

def test_valid():
    w,o=valid(); assert boundary.validate(w,1000,1,o,JOB)

@pytest.mark.parametrize('key,value',[('uid',1000),('netns',1),('pid',True),('checks',{}),('checks',{k:1 for k in boundary.CHECKS})])
def test_invalid_worker(key,value):
    w,o=valid(); w[key]=value; assert not boundary.validate(w,1000,1,o,JOB)

@pytest.mark.parametrize('key,value',[('DynamicUser','no'),('PrivateNetwork','no'),('RuntimeDirectoryPreserve','yes'),('MainPID','1'),('ActiveState','inactive')])
def test_invalid_properties(key,value):
    w,o=valid(); o[key]=value; assert not boundary.validate(w,1000,1,o,JOB)

def test_no_systemd(monkeypatch):
    monkeypatch.setattr(boundary.os,'geteuid',lambda:0); r=boundary.probe(); assert r['status']=='NOT_VERIFIED' and r['live_admission']=='DENIED'


def test_concurrent_consume_revoke(worker):
    from concurrent.futures import ThreadPoolExecutor
    n,p=worker; d=n['plan_digest'](JOB); assert n['record'](p,JOB,d,'ISSUE')=='READY'
    with ThreadPoolExecutor(max_workers=2) as pool:
        a=pool.submit(n['child_transition'],p,JOB,d,'CONSUME'); b=pool.submit(n['child_transition'],p,JOB,d,'REVOKE')
        values={a.result(),b.result()}
    assert values in ({'CONSUMED','DENIED'},{'REVOKED','DENIED'})
