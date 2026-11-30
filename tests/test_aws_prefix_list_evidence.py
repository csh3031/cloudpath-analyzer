"""Prefix lists are evidence, not a guarantee of live traffic."""
import hashlib,json
from pathlib import Path
import pytest
from backend.aws.prefix_list_evidence import load_prefix_lists,match_prefix_list,FORMAT
from backend.aws.policy_evidence import _sg,evaluate_observed_policy
from backend.aws.session_evidence import analyze_observed_session
from backend.aws.ecs_session_evidence import analyze_ecs_task_session
from backend.aws.eks_session_evidence import analyze_eks_pod_session
from test_aws_direct_sg_reference import fixtures,A,B,rule
from test_aws_policy_evidence import setup
from test_aws_forwarding_evidence import SRC,DST
from test_aws_inventory import raw

P='pl-11111111'; T='2026-11-25T11:00:00+00:00'; REGION='ap-northeast-2'; ID='test-identity'
ROOT=Path(__file__).resolve().parents[1]/'samples/aws/phase7_demo'

def wrap(entries=None,**updates):
    row=dict(id=P,kind='CUSTOMER_MANAGED',address_family='IPv4',state='create-complete',version_before=2,version_after=2,entries_version=2,complete=True,entries=['10.0.0.0/16'] if entries is None else entries)
    row.update(updates)
    return dict(format=FORMAT,inventory_identity=ID,region=REGION,collected_at=T,prefix_lists=[row])

def load(d,identity=ID,region=REGION,t=T,**kw):return load_prefix_lists(raw(d),identity,region,t,**kw)
def prefix_rule(**kw):return dict(IpProtocol='tcp',FromPort=443,ToPort=443,PrefixListIds=[{'PrefixListId':P}])|kw

@pytest.mark.parametrize('entries,expected',[(['10.0.2.0/24'],True),(['10.0.1.0/24'],False),([],False),(['0.0.0.0/0'],True),(['10.0.2.10/32'],True)])
def test_membership(entries,expected):
    lists,s=load(wrap(entries)); match,detail=match_prefix_list({'PrefixListId':P},lists,'10.0.2.10');assert match is expected and detail['prefix_list_version']==2 and s['live_observation'] is False

@pytest.mark.parametrize('change,reason',[
    ({'kind':'AWS_MANAGED'},'PREFIX_LIST_PROFILE_UNSUPPORTED'),({'address_family':'IPv6'},'PREFIX_LIST_PROFILE_UNSUPPORTED'),({'state':'modify-in-progress'},'PREFIX_LIST_STATE_UNCONFIRMED'),({'version_after':3},'PREFIX_LIST_VERSION_UNCONFIRMED'),({'entries_version':1},'PREFIX_LIST_VERSION_UNCONFIRMED'),({'version_before':True},'PREFIX_LIST_VERSION_UNCONFIRMED'),({'complete':False},'PREFIX_LIST_ENTRIES_INCOMPLETE'),({'entries':['10.0.0.1/24']},'PREFIX_LIST_CIDRS_INVALID'),({'entries':['::/0']},'PREFIX_LIST_CIDRS_INVALID'),({'entries':['10.0.0.0/16']*2},'PREFIX_LIST_CIDRS_INVALID'),({'entries':[2]},'PREFIX_LIST_CIDRS_INVALID')])
def test_unresolved(change,reason):
    lists,s=load(wrap(**change));match,detail=match_prefix_list({'PrefixListId':P},lists,'10.0.2.10');assert match is None and detail['reason']==reason

@pytest.mark.parametrize('field,value,reason',[('inventory_identity','other','PREFIX_LIST_INVENTORY_IDENTITY_MISMATCH'),('region','us-east-1','PREFIX_LIST_REGION_MISMATCH'),('collected_at','2026-11-25T11:05:01+00:00','PREFIX_LIST_SNAPSHOT_TIME_GAP')])
def test_scope(field,value,reason):
    d=wrap();d[field]=value;lists,s=load(d);assert s['reason']==reason and match_prefix_list({'PrefixListId':P},lists,'10.0.2.10')[0] is None

def test_full_time_window():
    d=wrap();d['collected_at']='2026-11-25T11:04:00+00:00';lists,s=load(d,additional_times=('2026-11-25T10:58:00+00:00',));assert s['time_gap_seconds']==360 and s['status']=='UNRESOLVED'

@pytest.mark.parametrize('case',['duplicate','invalid_id','bad_date','too_many_entries','bad_wrapper','nonlist','unknown_key'])
def test_malformed(case):
    d=wrap()
    if case=='duplicate':d['prefix_lists']*=2
    elif case=='invalid_id':d['prefix_lists'][0]['id']='invalid'
    elif case=='bad_date':d['collected_at']='2026-11-25T11:00:00'
    elif case=='too_many_entries':d['prefix_lists'][0]['entries']=['10.0.0.0/16']*1001
    elif case=='bad_wrapper':d['format']='other'
    elif case=='nonlist':d['prefix_lists']={}
    else:d['prefix_lists'][0]['extra']=1
    with pytest.raises(ValueError):load(d)

@pytest.mark.parametrize('egress',[True,False])
@pytest.mark.parametrize('case,expected',[('match','ALLOW_CANDIDATE'),('miss','BLOCKED'),('missing','UNKNOWN'),('incomplete','UNKNOWN'),('union','ALLOW_CANDIDATE'),('wrong_port','BLOCKED'),('wrong_protocol','BLOCKED'),('unknown_port','UNKNOWN')])
def test_sg(egress,case,expected):
    g,a,b=fixtures();rs=[prefix_rule()];d=wrap()
    if case=='miss':d=wrap(['192.0.2.0/24'])
    elif case=='missing':d['prefix_lists']=[]
    elif case=='incomplete':d=wrap(complete=False)
    elif case=='union':d=wrap(complete=False);rs.append(rule(B))
    elif case=='wrong_port':rs=[prefix_rule(FromPort=80,ToPort=80)]
    elif case=='wrong_protocol':rs=[prefix_rule(IpProtocol='udp')]
    elif case=='unknown_port':rs=[prefix_rule(FromPort=None)]
    g[A]['IpPermissionsEgress' if egress else 'IpPermissions']=rs;lists,_=load(d)
    r=_sg(g,a,b,egress,443,direct_same_vpc=True,prefix_lists=lists);assert r['status']==expected
    if case=='match':assert r['reason']=='MATCHING_IPV4_PREFIX_LIST_RULE' and r['matched_cidr']=='10.0.0.0/16'

def evidence(inv,entries=None,**kw):
    d=wrap(entries,**kw); meta=json.loads(inv);d.update(inventory_identity='sha256-aws-'+('v2' if meta['format'].endswith('v2') else 'v1')+':'+hashlib.sha256(inv).hexdigest(),region=meta['region'],collected_at=meta['collected_at']);return raw(d)

@pytest.mark.parametrize('entries,expected',[(['10.0.0.0/16'],'ALLOW_CANDIDATE'),(['192.0.2.0/24'],'BLOCKED')])
def test_ec2(entries,expected):
    d=setup();d['inventory']['SecurityGroups'][0]['IpPermissions']=[prefix_rule()];inv=raw(d);pl=evidence(inv,entries)
    r=evaluate_observed_policy(inv,SRC,DST,50000,443,prefix_list_raw=pl);assert r['request']['checks'][-1]['status']==expected and r['response']['checks'][0]['status']=='CONDITIONAL'
    s=analyze_observed_session(inv,SRC,DST,50000,443,prefix_list_raw=pl);assert s['predicted_connectivity']==('BLOCKED' if expected=='BLOCKED' else 'UNKNOWN')

def test_ecs():
    d=json.loads((ROOT/'ecs_task_inventory.json').read_bytes());d['inventory']['SecurityGroups'][0]['IpPermissions']=[prefix_rule()];inv=raw(d)
    r=analyze_ecs_task_session(inv,(ROOT/'ecs_task_evidence.json').read_bytes(),'1'*32,'2'*32,50000,443,prefix_list_raw=evidence(inv));assert r['request_status']=='CONDITIONAL_CANDIDATE' and r['request'][-1]['reason']=='MATCHING_IPV4_PREFIX_LIST_RULE' and r['session_status']=='UNKNOWN'

def test_eks():
    d=json.loads((ROOT/'eks_pod_inventory.json').read_bytes());d['inventory']['SecurityGroups'][0]['IpPermissions']=[prefix_rule()];inv=raw(d)
    eks=json.loads((ROOT/'eks_policy_pods.json').read_bytes());eks['inventory_identity']='sha256-aws-v2:'+hashlib.sha256(inv).hexdigest();er=raw(eks)
    policy=json.loads((ROOT/'eks_network_policy_evidence.json').read_bytes());policy['eks_input_identity']='sha256-eks-pod-v1:'+hashlib.sha256(er).hexdigest()
    r=analyze_eks_pod_session(inv,er,raw(policy),'demo','app-1','demo','app-2',50000,443,prefix_list_raw=evidence(inv));assert r['request_status']=='CONDITIONAL_CANDIDATE' and next(x for x in r['request'] if x['stage']=='DESTINATION_SG_INGRESS')['reason']=='MATCHING_IPV4_PREFIX_LIST_RULE' and r['session_status']=='UNKNOWN'

# H1a: the same inventory-bound list feeds SG checks and route selection.
from backend.aws.forwarding_evidence import trace_observed_forwarding
from test_aws_forwarding_evidence import explicit, pair
from test_aws_inventory import S

@pytest.mark.parametrize('case,expected,reason',[
    ('absent','UNKNOWN','PREFIX_LIST_CONTENTS_NOT_COLLECTED'),
    ('nonmatch','FORWARDING_CANDIDATE','OBSERVED_CROSS_SUBNET_LOCAL_PATH'),
    ('empty','FORWARDING_CANDIDATE','OBSERVED_CROSS_SUBNET_LOCAL_PATH'),
    ('match','UNKNOWN','SELECTED_ROUTE_TARGET_OUT_OF_SCOPE'),
    ('blackhole','BLOCKED','SELECTED_ROUTE_BLACKHOLE'),
    ('local_target','UNKNOWN','LOCAL_ROUTE_CIDR_NOT_PRIMARY_VPC'),
    ('incomplete','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),
    ('mismatch','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),
    ('missing','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),
    ('stale','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),
    ('overlap','UNKNOWN','OVERLAPPING_PREFIX_LIST_ROUTE_PRIORITY_UNCONFIRMED'),
    ('more_specific_cidr','FORWARDING_CANDIDATE','OBSERVED_CROSS_SUBNET_LOCAL_PATH'),
    ('propagation','UNKNOWN','ROUTE_PROPAGATION_NOT_IN_SCOPE'),
])
def test_h1a_ec2_route(case,expected,reason):
    d=setup(); t=explicit(d,S); t['Routes'].append(dict(DestinationPrefixListId=P,GatewayId='local' if case=='local_target' else 'igw-12345678',State='blackhole' if case=='blackhole' else 'active',Origin='CreateRoute'))
    entries=['10.0.2.0/24']
    if case=='nonmatch' or case=='propagation': entries=['192.0.2.0/24']
    if case=='empty': entries=[]
    if case=='more_specific_cidr': entries=['10.0.0.0/8']
    if case=='overlap': t['Routes'].append(dict(DestinationPrefixListId='pl-22222222',GatewayId='igw-87654321',State='active',Origin='CreateRoute'))
    if case=='propagation': t['PropagatingVgws']=[{'GatewayId':'vgw-12345678'}]
    b=raw(d); pl=json.loads(evidence(b,entries,complete=case!='incomplete'))
    if case=='mismatch': pl['inventory_identity']='other'
    if case=='missing': pl['prefix_lists']=[]
    if case=='stale': pl['collected_at']='2026-11-25T11:05:01+00:00'
    if case=='overlap': pl['prefix_lists'].append(dict(pl['prefix_lists'][0],id='pl-22222222'))
    pr=None if case=='absent' else raw(pl)
    r=trace_observed_forwarding(b,SRC,DST,prefix_list_raw=pr)
    assert (r['request']['status'],r['request']['reason'])==(expected,reason)
    assert r['response']['status']=='FORWARDING_CANDIDATE' and r['session_status']=='NOT_EVALUATED' and not r['live_observation']
    if case in ('match','blackhole','local_target'): assert r['request']['route_lookup']['matched_cidr']=='10.0.2.0/24'
    s=analyze_observed_session(b,SRC,DST,50000,443,prefix_list_raw=pr)
    assert s['predicted_connectivity']==('BLOCKED' if expected=='BLOCKED' else 'UNKNOWN')
    assert s['response']['status']==('REACHABLE' if expected=='FORWARDING_CANDIDATE' else 'NOT_EVALUATED')
    if expected!='FORWARDING_CANDIDATE': assert s['request']['trace'][-1]=='request:ROUTE_LOOKUP'

@pytest.mark.parametrize('match',[False,True])
def test_h1a_same_subnet(match):
    d=pair('10.0.1.11',S);d['inventory']['RouteTables'][0]['Routes'].append(dict(DestinationPrefixListId=P,GatewayId='igw-12345678',State='active'))
    b=raw(d);r=trace_observed_forwarding(b,SRC,'10.0.1.11',prefix_list_raw=evidence(b,['10.0.1.0/24'] if match else ['192.0.2.0/24']))
    for direction in ('request','response'):
        p=r[direction]; assert p['status']==('UNKNOWN' if match else 'FORWARDING_CANDIDATE') and p['route_lookup'] is None
        assert p['local_delivery']['status']==('UNKNOWN' if match else 'ALLOW_CANDIDATE')
        assert not any(h['stage']=='ROUTE_LOOKUP' for h in p['hops'])

@pytest.mark.parametrize('kind',['ecs','eks'])
@pytest.mark.parametrize('case',['nonmatch','blackhole','incomplete','propagation'])
def test_h1a_workload_routes(kind,case):
    d=json.loads((ROOT/('ecs_task_inventory.json' if kind=='ecs' else 'eks_pod_inventory.json')).read_bytes())
    for t in d['inventory']['RouteTables']:
        t['Routes'].append(dict(DestinationPrefixListId=P,GatewayId='igw-12345678',State='blackhole' if case=='blackhole' else 'active'))
        if case=='propagation':t['PropagatingVgws']=[{'GatewayId':'vgw-12345678'}]
    inv=raw(d); pl=evidence(inv,['10.0.2.0/24'] if case=='blackhole' else ['192.0.2.0/24'],complete=case!='incomplete')
    if kind=='ecs': r=analyze_ecs_task_session(inv,(ROOT/'ecs_task_evidence.json').read_bytes(),'1'*32,'2'*32,50000,443,prefix_list_raw=pl)
    else:
        eks=json.loads((ROOT/'eks_policy_pods.json').read_bytes());eks['inventory_identity']='sha256-aws-v2:'+hashlib.sha256(inv).hexdigest();er=raw(eks)
        policy=json.loads((ROOT/'eks_network_policy_evidence.json').read_bytes());policy['eks_input_identity']='sha256-eks-pod-v1:'+hashlib.sha256(er).hexdigest()
        r=analyze_eks_pod_session(inv,er,raw(policy),'demo','app-1','demo','app-2',50000,443,prefix_list_raw=pl)
    route=next(x for x in r['request'] if x['stage']=='LOCAL_ROUTE')
    assert (route['status'],route['reason'])=={'nonmatch':('ALLOW_CANDIDATE','OBSERVED_ACTIVE_LOCAL_ROUTE'),'blackhole':('BLOCKED','SELECTED_ROUTE_BLACKHOLE'),'incomplete':('UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),'propagation':('UNKNOWN','ROUTE_PROPAGATION_NOT_IN_SCOPE')}[case]
    assert r['request_status']=={'nonmatch':'CONDITIONAL_CANDIDATE','blackhole':'BLOCKED','incomplete':'UNKNOWN','propagation':'UNKNOWN'}[case]
    assert r['session_status']==('BLOCKED' if case=='blackhole' else 'UNKNOWN') and not r['live_observation']

# H1b: cross-VPC and egress caller contracts using existing synthetic inventory.
import json as _h1b_json
from pathlib import Path as _H1bPath
from backend.aws.snapshot import load_aws_snapshot as _h1b_snapshot
from backend.aws.peering_session_evidence import analyze_peering_session as _h1b_peer
from backend.aws.tgw_session_evidence import analyze_tgw_session as _h1b_tgw
from backend.aws.egress_session_evidence import analyze_internet_egress_session as _h1b_egress


def _h1b_sample(name):
    return _h1b_json.loads((_H1bPath(__file__).resolve().parents[1]/'samples/aws/phase7_demo'/f'{name}.json').read_text())


def _h1b_raw(doc):
    return _h1b_json.dumps(doc).encode()


def _h1b_list(doc, cidr, *, stamp=None, version=1):
    _, identity, meta = _h1b_snapshot(_h1b_raw(doc))
    return dict(format='cloudpath-aws-prefix-lists-v1',inventory_identity=identity,region=meta['region'],collected_at=stamp or meta['collected_at'],prefix_lists=[dict(id='pl-12345678',kind='CUSTOMER_MANAGED',address_family='IPv4',state='create-complete',version_before=1,version_after=version,entries_version=1,complete=True,entries=[cidr])])


def _h1b_link(kind):
    docs=[_h1b_sample(kind+'_source_policy_candidate'),_h1b_sample(kind+'_destination_policy_candidate'),_h1b_sample('peering_connections' if kind=='peering' else 'tgw_evidence')]
    return docs, _h1b_peer if kind=='peering' else _h1b_tgw


def _h1b_replace_route(doc, index=-1):
    route=doc['inventory']['RouteTables'][0]['Routes'][index]
    route.pop('DestinationCidrBlock'); route['DestinationPrefixListId']='pl-12345678'
    return route


def _h1b_sg(doc, direction):
    doc['inventory']['SecurityGroups'][0][direction]=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,PrefixListIds=[dict(PrefixListId='pl-12345678')])]


@pytest.mark.parametrize('kind',['peering','tgw'])
@pytest.mark.parametrize('mode',['valid','missing','wrong_side','wrong_version','nonmatch','blackhole','propagation','cross_window'])
def test_h1b_link_route(kind,mode):
    d,fn=_h1b_link(kind)
    route=_h1b_replace_route(d[0]); _h1b_replace_route(d[1]);
    if mode=='blackhole': route['State']='blackhole'
    if mode=='propagation': d[0]['inventory']['RouteTables'][0]['PropagatingVgws']=[dict(GatewayId='vgw-12345678')]
    a=_h1b_list(d[0],'10.1.0.0/16' if mode!='nonmatch' else '10.2.0.0/16',version=2 if mode=='wrong_version' else 1)
    b=_h1b_list(d[1],'10.0.0.0/16')
    if mode=='cross_window':
        from datetime import datetime,timedelta
        a['collected_at']=(datetime.fromisoformat(d[0]['collected_at'])-timedelta(seconds=290)).isoformat()
        b['collected_at']=(datetime.fromisoformat(d[1]['collected_at'])+timedelta(seconds=290)).isoformat()
    r=fn(*map(_h1b_raw,d),'10.0.1.10','10.1.2.10',50000,443,source_prefix_list_raw=None if mode=='missing' else _h1b_raw(b if mode=='wrong_side' else a),destination_prefix_list_raw=_h1b_raw(b))
    assert not r['live_observation'] and r['session_status']!= 'REACHABLE'
    stage='PEERING_ROUTE' if kind=='peering' else 'SOURCE_VPC_ROUTE'
    if mode=='valid':
        assert r['request_status']==r['response_status']=='CONDITIONAL_CANDIDATE'
        assert r['session_status']=='UNKNOWN'
    else:
        assert r['first_request_stop']==stage
        assert r['request_status']==('BLOCKED' if mode=='blackhole' else 'UNKNOWN')
        assert r['response_status']=='NOT_EVALUATED'
    if mode=='cross_window': assert r['route']['prefix_list_evidence']['source']['reason']=='PREFIX_LIST_SNAPSHOT_TIME_GAP'


@pytest.mark.parametrize('kind',['peering','tgw'])
@pytest.mark.parametrize('mode',['valid','wrong_side','reference'])
def test_h1b_link_sg(kind,mode):
    d,fn=_h1b_link(kind)
    _h1b_sg(d[0],'IpPermissionsEgress'); _h1b_sg(d[1],'IpPermissions')
    if mode=='reference':
        rule=d[1]['inventory']['SecurityGroups'][0]['IpPermissions'][0];rule.pop('PrefixListIds');rule['UserIdGroupPairs']=[dict(GroupId=d[0]['inventory']['SecurityGroups'][0]['GroupId'])]
    a=_h1b_raw(_h1b_list(d[0],'10.1.0.0/16')); b=_h1b_raw(_h1b_list(d[1],'10.0.0.0/16'))
    r=fn(*map(_h1b_raw,d),'10.0.1.10','10.1.2.10',50000,443,source_prefix_list_raw=a,destination_prefix_list_raw=a if mode=='wrong_side' else b)
    assert r['request'][0]['reason']=='MATCHING_IPV4_PREFIX_LIST_RULE'
    assert r['request'][-1]['status']==('ALLOW_CANDIDATE' if mode=='valid' else 'UNKNOWN')
    assert r['request_status']==('CONDITIONAL_CANDIDATE' if mode=='valid' else 'UNKNOWN')
    assert r['session_status']=='UNKNOWN'


def test_h1b_tgw_local_prefix_not_primary():
    d,fn=_h1b_link('tgw'); _h1b_replace_route(d[1],0)
    a=_h1b_raw(_h1b_list(d[0],'10.1.0.0/16')); b=_h1b_raw(_h1b_list(d[1],'10.1.0.0/16'))
    r=fn(*map(_h1b_raw,d),'10.0.1.10','10.1.2.10',50000,443,source_prefix_list_raw=a,destination_prefix_list_raw=b)
    assert r['first_request_stop']=='DESTINATION_ATTACHMENT_LOCAL_ROUTE' and r['request_status']=='UNKNOWN'


@pytest.mark.parametrize('mode',['valid','missing','wrong_version','blackhole','nonmatch','propagation'])
def test_h1b_egress_prefix(mode):
    d=_h1b_sample('public_nat_egress_policy_candidate')
    route=d['inventory']['RouteTables'][1]['Routes'][1];route.pop('DestinationCidrBlock');route['DestinationPrefixListId']='pl-12345678'
    if mode=='blackhole': route['State']='blackhole'
    if mode=='propagation': d['inventory']['RouteTables'][1]['PropagatingVgws']=[dict(GatewayId='vgw-12345678')]
    _h1b_sg(d,'IpPermissionsEgress')
    pl=_h1b_list(d,'8.8.8.0/24' if mode!='nonmatch' else '9.9.9.0/24',version=2 if mode=='wrong_version' else 1)
    r=_h1b_egress(_h1b_raw(d),'10.0.1.10','8.8.8.8',50000,443,prefix_list_raw=None if mode=='missing' else _h1b_raw(pl))
    assert r['internet_reachability']=='UNKNOWN'
    assert r['session_status']==('BLOCKED' if mode in ('blackhole','nonmatch') else 'UNKNOWN')
    assert not r['live_observation']
    if mode=='valid':
        assert r['request_status']=='CONDITIONAL_CANDIDATE'
        assert r['request'][0]['reason']=='MATCHING_IPV4_PREFIX_LIST_RULE'
        assert next(x for x in r['response'] if x['stage']=='NAT_RETURN_ROUTE')['status']=='ALLOW_CANDIDATE'
    elif mode in ('blackhole','propagation'):
        assert r['first_request_stop']=='SOURCE_ROUTE'
        assert r['request_status']==('BLOCKED' if mode=='blackhole' else 'UNKNOWN')
    else: assert r['first_request_stop']=='SOURCE_SG_EGRESS'


@pytest.mark.parametrize('kind',['peering','tgw'])
@pytest.mark.parametrize('mode',['blackhole','missing'])
def test_h1b_link_reverse_only(kind,mode):
    d,fn=_h1b_link(kind)
    route=_h1b_replace_route(d[1])
    if mode=='blackhole': route['State']='blackhole'
    a=_h1b_raw(_h1b_list(d[0],'10.1.0.0/16')); b=_h1b_raw(_h1b_list(d[1],'10.0.0.0/16'))
    r=fn(*map(_h1b_raw,d),'10.0.1.10','10.1.2.10',50000,443,source_prefix_list_raw=a,destination_prefix_list_raw=b if mode=='blackhole' else None)
    if kind=='tgw' and mode=='missing':
        # The destination attachment uses the same VPC table; an unresolved
        # list there may affect the forward lookup too. Do not assume nonmatch.
        assert r['request_status']=='UNKNOWN'
        assert r['first_request_stop']=='DESTINATION_ATTACHMENT_LOCAL_ROUTE'
        assert r['response_status']=='NOT_EVALUATED'
    else:
        assert r['request_status']=='CONDITIONAL_CANDIDATE' and r['first_request_stop'] is None
        assert r['response_status']==('BLOCKED' if mode=='blackhole' else 'UNKNOWN')
        assert r['conditional_first_response_stop']==('PEERING_ROUTE' if kind=='peering' else 'SOURCE_VPC_ROUTE')
    assert r['session_status']=='UNKNOWN'


def test_h1b_egress_nat_second_route():
    d=_h1b_sample('public_nat_egress_policy_candidate')
    _h1b_replace_route(d,1)['State']='blackhole'
    pl=_h1b_raw(_h1b_list(d,'8.8.8.0/24'))
    r=_h1b_egress(_h1b_raw(d),'10.0.1.10','8.8.8.8',50000,443,prefix_list_raw=pl)
    assert r['first_request_stop']=='NAT_ROUTE' and r['request_status']=='BLOCKED'
    assert not r['response'] and r['internet_reachability']=='UNKNOWN'


def test_h1b_tgw_table_prefix_not_vpc_prefix():
    d,fn=_h1b_link('tgw')
    route=d[2]['route_exports'][0]['Routes'][0]; route.pop('DestinationCidrBlock');route['PrefixListId']='pl-12345678'
    a=_h1b_raw(_h1b_list(d[0],'10.1.0.0/16')); b=_h1b_raw(_h1b_list(d[1],'10.0.0.0/16'))
    r=fn(*map(_h1b_raw,d),'10.0.1.10','10.1.2.10',50000,443,source_prefix_list_raw=a,destination_prefix_list_raw=b)
    assert r['first_request_stop']=='TGW_ROUTE' and r['request_status']=='UNKNOWN'
    assert r['route']['request']['tgw_route']['reason']=='TGW_DESTINATION_UNRESOLVED'


def test_h1b_invalid_link_envelope():
    d,fn=_h1b_link('peering')
    with pytest.raises(ValueError):
        fn(*map(_h1b_raw,d),'10.0.1.10','10.1.2.10',50000,443,source_prefix_list_raw=b'[]')
