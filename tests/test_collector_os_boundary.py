import pytest
from scripts.collector_os_boundary import command,validate,MARKER

UNIT='cloudpath-offline-'+'a'*32+'.service'

def example():
    w=dict(uid=61234,pid=123,credential_ok=True,credential_path=f'/run/credentials/{UNIT}/cp-canary',home_denied=True,ipv4_denied=True,ipv6_denied=True,netns=456,no_new_privs=True,caps_zero=True,seccomp=True)
    o=dict(MainPID='123',DynamicUser='yes',PrivateNetwork='yes',ProtectHome='yes',NoNewPrivileges='yes',KillMode='control-group',ActiveState='active')
    return w,o

def test_fixed_command():
    c=command(UNIT,'/home/test/public-canary')
    assert c[:4]==['/usr/bin/sudo','-k','--','/usr/bin/systemd-run']
    for p in ('DynamicUser=yes','PrivateNetwork=yes','ProtectHome=yes','NoNewPrivileges=yes','CapabilityBoundingSet=','RestrictAddressFamilies=AF_UNIX','KillMode=control-group','SetCredential=cp-canary:'+MARKER):
        assert '--property='+p in c
    assert '/usr/bin/python3' in c and 'bash' not in c

@pytest.mark.parametrize('unit',['','a.service','--property=User=root','cloudpath-offline-'+'b'*32+'.socket'])
def test_unit_rejected(unit):
    with pytest.raises(ValueError): command(unit,'/fixture')

def test_valid():
    w,o=example(); assert validate(w,1000,234,UNIT,o,True,True)

@pytest.mark.parametrize('key,value',[('uid',1000),('uid',0),('uid',True),('pid',0),('netns',234),('credential_ok',False),('credential_path','/tmp/fake'),('home_denied',False),('ipv4_denied',False),('ipv6_denied',False),('no_new_privs',False),('caps_zero',False),('seccomp',1),('extra',True)])
def test_worker_negative(key,value):
    w,o=example(); w[key]=value; assert not validate(w,1000,234,UNIT,o,True,True)

@pytest.mark.parametrize('key',['MainPID','DynamicUser','PrivateNetwork','ProtectHome','NoNewPrivileges','KillMode','ActiveState'])
def test_independent_metadata_negative(key):
    w,o=example(); o[key]='wrong'; assert not validate(w,1000,234,UNIT,o,True,True)

@pytest.mark.parametrize('denied,control',[(False,True),(True,False),(1,True),(True,1)])
def test_host_negative(denied,control):
    w,o=example(); assert not validate(w,1000,234,UNIT,o,denied,control)
