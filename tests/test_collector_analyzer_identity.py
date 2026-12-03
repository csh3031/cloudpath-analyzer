import pytest
from scripts.collector_analyzer_identity import assess, command, PREFIX, BLOCKED, PROPS


def inputs():
    return dict(uid=61234,gid=61234,groups=[61234],no_new_privs=True,caps_zero=True,netns=12,paths_hidden={p:True for p in BLOCKED}),1000,11,{0,27,1000,999},{p:True for p in BLOCKED}


def test_fixed_offline_command():
    c=command(PREFIX+'a'*32+'.service')
    assert c[:4]==['/usr/bin/sudo','-k','--','/usr/bin/systemd-run']
    assert all('--property='+p in c for p in PROPS)
    assert 'PrivateNetwork=yes' in PROPS and 'CapabilityBoundingSet=' in PROPS
    assert 'AmbientCapabilities=' in PROPS and 'ProtectHome=yes' in PROPS

@pytest.mark.parametrize('unit',['','x.service',PREFIX+'a'*31+'.service',PREFIX+'a'*32+'.socket',None])
def test_invalid_unit(unit):
    with pytest.raises(ValueError): command(unit)


def test_valid():
    assert assess(*inputs())

@pytest.mark.parametrize('key,value',[('uid',0),('uid',1000),('uid',True),('gid',0),('gid',27),('groups',[999]),('groups',[0]),('groups',[True]),('groups','x'),('no_new_privs',1),('no_new_privs',False),('caps_zero',False),('netns',11),('netns',0),('extra',True)])
def test_bad_worker(key,value):
    w,*rest=inputs();w[key]=value;assert not assess(w,*rest)

@pytest.mark.parametrize('path',BLOCKED)
def test_visible_path(path):
    w,*rest=inputs();w['paths_hidden'][path]=False;assert not assess(w,*rest)


def test_missing_path():
    w,*rest=inputs();w['paths_hidden'].pop(BLOCKED[0]);assert not assess(w,*rest)


def test_absent_host_path_is_not_claimed_as_control():
    w,uid,ns,groups,paths=inputs();paths[BLOCKED[0]]=False;assert assess(w,uid,ns,groups,paths)


def test_invalid_control():
    w,uid,ns,groups,paths=inputs();paths[BLOCKED[0]]=1;assert not assess(w,uid,ns,groups,paths)


import stat
from scripts.collector_analyzer_identity import path_verdict, evaluate_worker, WORKER


def sample(path='/run/docker.sock'):
    kind=stat.S_IFDIR if path=='/mnt' else stat.S_IFSOCK
    original=(1,100,kind|0o660)
    replacement=dict(state='PRESENT',mountpoint=True,dev=1,ino=200,mode=kind,writable=False,searchable=False)
    return original,replacement

@pytest.mark.parametrize('path',BLOCKED)
def test_verified_zero_mode_replacement(path):
    orig,obs=sample(path)
    assert path_verdict(path,orig,orig,obs,True)=='MASKED_ZERO_MODE_REPLACEMENT'

@pytest.mark.parametrize('state',['MISSING','DENIED'])
def test_verified_hidden_path(state):
    orig,_=sample()
    assert path_verdict(BLOCKED[0],orig,orig,dict(state=state,mountpoint=True),True)=='HIDDEN_WITH_HOST_EXISTENCE_CONTROL'

@pytest.mark.parametrize('mutation,expected',[
    ({'ino':100},'ORIGINAL_OBJECT_VISIBLE'),
    ({'mode':stat.S_IFSOCK|0o200},'REPLACEMENT_TYPE_OR_MODE_NOT_VERIFIED'),
    ({'mode':stat.S_IFREG},'REPLACEMENT_TYPE_OR_MODE_NOT_VERIFIED'),
    ({'writable':True},'REPLACEMENT_ACCESS_NOT_DENIED'),
    ({'searchable':True},'REPLACEMENT_ACCESS_NOT_DENIED'),
    ({'mountpoint':False},'EXACT_MOUNT_NOT_VERIFIED'),
    ({'state':'ERROR'},'OBSERVATION_NOT_VERIFIED'),
    ({'ino':True},'OBSERVATION_NOT_VERIFIED'),
    ({'ino':0},'OBSERVATION_NOT_VERIFIED'),
])
def test_invalid_replacement(mutation,expected):
    orig,obs=sample();obs.update(mutation)
    assert path_verdict(BLOCKED[0],orig,orig,obs,True)==expected

@pytest.mark.parametrize('case,expected',[
    ('absent','NO_HOST_EXISTENCE_CONTROL'),
    ('changed','HOST_OBJECT_CHANGED'),
    ('same_namespace','MOUNT_NAMESPACE_NOT_VERIFIED'),
    ('wrong_type','UNEXPECTED_HOST_OBJECT_TYPE'),
])
def test_missing_or_invalid_control(case,expected):
    orig,obs=sample();after=orig;distinct=True
    if case=='absent': orig=after=None
    if case=='changed': after=(1,101,orig[2])
    if case=='same_namespace': distinct=False
    if case=='wrong_type': orig=after=(1,100,stat.S_IFREG|0o600)
    assert path_verdict(BLOCKED[0],orig,after,obs,distinct)==expected


def test_worker_observation_schema_and_mount_namespace():
    w,*_=inputs();del w['paths_hidden'];w['mntns']=30
    host={p:sample(p)[0] for p in BLOCKED};w['observations']={p:sample(p)[1] for p in BLOCKED}
    normalized,verdicts,distinct=evaluate_worker(w,host,host,29)
    assert distinct and all(normalized['paths_hidden'].values())
    normalized,verdicts,distinct=evaluate_worker(w,host,host,30)
    assert not distinct and not any(normalized['paths_hidden'].values())
    w['observations'].pop(BLOCKED[0])
    with pytest.raises(RuntimeError): evaluate_worker(w,host,host,29)


def test_embedded_worker_compiles():
    compile(WORKER,'<offline-worker>','exec')
