import copy,hashlib,json
from pathlib import Path
import pytest
from backend.aws.eks_service_session_evidence import analyze_eks_service_session, PROFILE
P=Path(__file__).resolve().parents[1]/'samples/aws/phase7_demo'

def inputs(mixed=False):
    return [(P/'eks_pod_inventory.json').read_bytes(),*[json.loads((P/n).read_bytes()) for n in ('eks_service_session_pods.json','eks_service_session_mixed_services.json' if mixed else 'eks_service_session_services.json','eks_service_session_policy.json','eks_service_session_mixed_translation.json' if mixed else 'eks_service_translation_evidence.json')]]

def run(e=None,port=443,service=None,bind=True,source='app-1',source_port=50000,prefix_list_raw=None):
    inv,eks,svc,pol,tr=copy.deepcopy(e if e is not None else inputs())
    def raw(d): return json.dumps(d).encode()
    def id(p,d): return p+':'+hashlib.sha256(raw(d)).hexdigest()
    if bind:
        tr['eks_input_identity']=svc['eks_input_identity']=pol['eks_input_identity']=id('sha256-eks-pod-v1',eks)
        tr['service_input_identity']=id('sha256-eks-service-v1',svc);tr['policy_input_identity']=id('sha256-eks-network-policy-v1',pol)
    return analyze_eks_service_session(inv,raw(eks),raw(svc),raw(pol),raw(tr),'demo',source,'demo',service or 'demo-tls-'+str(port),source_port,port,prefix_list_raw=prefix_list_raw)

def test_allow():
    r=run(); b=r['branches'][0]; assert r['status']=='SERVICE_PATH_CONSTRAINTS_CANDIDATE' and r['backend_summary']=='ALL_BACKEND_CHECKS_CONDITIONAL'
    assert b['original_destination']=={'ip':'172.20.0.11','port':443}
    assert b['request_tuple']==dict(source_ip='10.0.1.70',source_port=50000,destination_ip='10.0.2.70',destination_port=443)
    assert b['conditional_reply_tuple']['client_visible_source_ip']=='172.20.0.11' and b['conditional_reply_tuple']['destination_port']==50000
    assert b['backend_check']['scope']=='COUNTERFACTUAL_DIRECT_BACKEND_LEG' and r['session_status']=='UNKNOWN' and not r['live_observation'] and r['target_selection']=='NOT_EVALUATED'

def test_sg_block():
    r=run(port=8443); b=r['branches'][0]; assert b['backend_check']['first_request_stop']=='DESTINATION_SG_INGRESS' and r['backend_summary']=='ALL_BACKEND_CHECKS_BLOCKED' and r['session_status']=='UNKNOWN'

def test_np_block():
    e=inputs();e[3]['networkPolicies'][0]['spec']['egress']=[];r=run(e); assert r['branches'][0]['backend_check']['first_request_stop']=='SOURCE_NETWORK_POLICY_EGRESS'

def test_unequal_port_and_hairpin():
    r=run(inputs(True),80,'demo-web'); a,b=r['branches'];assert r['status']=='UNKNOWN' and r['backend_summary']=='UNRESOLVED_BACKEND_PRESENT'
    assert a['reason']=='CROSS_NODE_SUBNET_REQUIRED' and a['candidate_destination']['port']==8080 and a['request_tuple'] is None
    assert b['reason']=='VPC_CNI_SERVICE_CONTAINER_PORT_MISMATCH' and b['request_tuple']['destination_port']==8081 and b['backend_check'] is None

@pytest.mark.parametrize('key',list(PROFILE))
def test_profile_unknown(key):
    e=inputs();e[4]['profile'][key]='ipvs' if key=='proxy_mode' else False;r=run(e);assert r['status']=='UNKNOWN' and r['branches'][0]['translation_status']=='CONFIGURED_MAPPING_ONLY' and r['branches'][0]['backend_check'] is None

@pytest.mark.parametrize('i',[3,4])
def test_incomplete(i):
    e=inputs();e[i]['complete']=False;assert run(e)['reason']=='EVIDENCE_INCOMPLETE'

@pytest.mark.parametrize('i',[1,2,3,4])
def test_gap(i):
    e=inputs();e[i]['collected_at']='2026-11-25T11:06:00+00:00';assert run(e)['reason']=='SNAPSHOT_TIME_GAP'

def test_global_gap():
    e=inputs();e[2]['collected_at']='2026-11-25T10:56:00+00:00';e[3]['collected_at']='2026-11-25T11:04:00+00:00';assert run(e)['reason']=='SNAPSHOT_TIME_GAP'

def test_bad_binding(): assert run(bind=False)['reason']=='EVIDENCE_IDENTITY_MISMATCH'
def test_uid():
    e=inputs();e[4]['source_pod_uid']='wrong';assert run(e)['reason']=='SOURCE_POD_UID_MISMATCH'
def test_source_missing(): assert run(source='missing')['reason']=='SOURCE_POD_UNCONFIRMED'
def test_service_missing(): assert run(service='missing')['reason']=='SERVICE_CORRELATION_UNCONFIRMED'
def test_port_missing(): assert run(port=81,service='demo-tls-443')['reason']=='SERVICE_CORRELATION_UNCONFIRMED'
def test_not_ready():
    e=inputs();e[2]['endpointSlices'][0]['endpoints'][0]['conditions']['ready']=False;assert run(e)['reason']=='SERVICE_CORRELATION_UNCONFIRMED'
def test_mismatch_port():
    e=inputs();e[2]['endpointSlices'][0]['ports'][0]['port']=444;assert run(e)['reason']=='SERVICE_CORRELATION_UNCONFIRMED'
def test_policy_unknown():
    e=inputs();e[3]['profile']['settled']=False;r=run(e);assert r['branches'][0]['reason']=='BACKEND_LEG_UNRESOLVED' and r['status']=='UNKNOWN'
@pytest.mark.parametrize('port',[0,65536,True])
def test_invalid_ports(port):
    with pytest.raises(ValueError):run(source_port=port)
def test_unknown_format():
    e=inputs();e[4]['format']='wrong'
    with pytest.raises(ValueError):run(e)
def test_extra_profile():
    e=inputs();e[4]['profile']['unexpected']=True;assert run(e)['branches'][0]['reason']=='TRANSLATION_PROFILE_UNCONFIRMED'
def test_bound_demo_raw():
    raw=[(P/n).read_bytes() for n in ('eks_pod_inventory.json','eks_service_session_pods.json','eks_service_session_services.json','eks_service_session_policy.json','eks_service_translation_evidence.json')]
    assert analyze_eks_service_session(*raw,'demo','app-1','demo','demo-tls-443',50000,443)['backend_summary']=='ALL_BACKEND_CHECKS_CONDITIONAL'

def test_named_port_mismatch():
    e=inputs();e[2]['services'][0]['spec']['ports'][0]['targetPort']='tls';e[2]['services'][0]['spec']['ports'][0]['name']='other';e[2]['endpointSlices'][0]['ports'][0]['name']='other'
    r=run(e);assert r['branches'][0]['reason']=='VPC_CNI_NAMED_PORT_MISMATCH' and r['branches'][0]['backend_check'] is None

def test_named_port_match():
    e=inputs();e[2]['services'][0]['spec']['ports'][0]['targetPort']='tls';assert run(e)['backend_summary']=='ALL_BACKEND_CHECKS_CONDITIONAL'

def test_partial_branch_not_overwritten_by_allow():
    e=inputs(True);e[2]['services'][0]['spec']['ports'][0].update(port=443,name='http');
    for pod,sl in zip(e[1]['pods'],e[2]['endpointSlices']):
        pod['spec']['containers'][0]['ports'][0]['containerPort']=443;sl['ports'][0].update(name='http',port=443)
    r=run(e,443,'demo-web');assert r['status']=='UNKNOWN' and r['backend_summary']=='UNRESOLVED_BACKEND_PRESENT'
    assert [b['status'] for b in r['branches']]==['UNKNOWN','BACKEND_PATH_CANDIDATE']


# H1c: Service DNAT branch evidence is bound to the complete collection window.
from backend.aws.snapshot import load_aws_snapshot

def h1c_inputs(*, route_side=None, sg=False, propagation=False, mixed=False):
    e=inputs(mixed); d=json.loads(e[0]); tables=d['inventory']['RouteTables']
    if route_side is not None:
        tables[route_side]['Routes'].append(dict(DestinationPrefixListId='pl-12345678',GatewayId='local',State='blackhole'))
    if propagation: tables[1]['PropagatingVgws']=[{'GatewayId':'vgw-12345678'}]
    if sg: d['inventory']['SecurityGroups'][0]['IpPermissions']=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,PrefixListIds=[{'PrefixListId':'pl-12345678'}])]
    e[0]=json.dumps(d).encode();_,identity,meta=load_aws_snapshot(e[0]);e[1]['inventory_identity']=identity
    pl=dict(format='cloudpath-aws-prefix-lists-v1',inventory_identity=identity,region=meta['region'],collected_at=meta['collected_at'],prefix_lists=[dict(id='pl-12345678',kind='CUSTOMER_MANAGED',address_family='IPv4',state='create-complete',version_before=1,version_after=1,entries_version=1,complete=True,entries=['10.0.2.0/24'])])
    return e,pl

def h1c_run(e,pl): return run(e,prefix_list_raw=None if pl is None else json.dumps(pl).encode())

@pytest.mark.parametrize('case,expected,reason',[
    ('match','BLOCKED','SELECTED_ROUTE_BLACKHOLE'),('vip_only','ALLOW_CANDIDATE','OBSERVED_ACTIVE_LOCAL_ROUTE'),
    ('missing','UNKNOWN','PREFIX_LIST_CONTENTS_NOT_COLLECTED'),('empty','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),
    ('wrong_identity','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),('wrong_region','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),
    ('version','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),('incomplete','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'),
    ('combined_window','UNKNOWN','PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED')])
def test_h1c_service_route(case,expected,reason):
    e,pl=h1c_inputs(route_side=1)
    if case=='vip_only': pl['prefix_lists'][0]['entries']=['172.20.0.11/32']
    if case=='missing': pl=None
    elif case=='empty': pl['prefix_lists']=[]
    elif case=='wrong_identity': pl['inventory_identity']='wrong'
    elif case=='wrong_region': pl['region']='us-west-1'
    elif case=='version': pl['prefix_lists'][0]['version_after']=2
    elif case=='incomplete': pl['prefix_lists'][0]['complete']=False
    elif case=='combined_window':
        pl['collected_at']='2026-11-25T10:57:00+00:00'; e[4]['collected_at']='2026-11-25T11:03:00+00:00'
    original=copy.deepcopy((e,pl)); r=h1c_run(e,pl); assert (e,pl)==original
    b=r['branches'][0]; leg=b['backend_check']; route=next(x for x in leg['request'] if x['stage']=='LOCAL_ROUTE')
    assert (route['status'],route['reason'])==(expected,reason)
    assert b['status']=={'BLOCKED':'BACKEND_CONSTRAINT_BLOCK_CANDIDATE','ALLOW_CANDIDATE':'BACKEND_PATH_CANDIDATE','UNKNOWN':'UNKNOWN'}[expected]
    assert r['session_status']=='UNKNOWN' and r['target_selection']=='NOT_EVALUATED' and not r['live_observation']
    if pl is not None: assert r['prefix_list_evidence']==leg['prefix_list_evidence']
    if case=='combined_window': assert r['prefix_list_evidence']['reason']=='PREFIX_LIST_SNAPSHOT_TIME_GAP' and r['prefix_list_evidence']['time_gap_seconds']==360

@pytest.mark.parametrize('match',[True,False])
def test_h1c_service_sg(match):
    e,pl=h1c_inputs(sg=True);pl['prefix_lists'][0]['entries']=['10.0.1.70/32' if match else '172.20.0.11/32']
    r=h1c_run(e,pl);b=r['branches'][0];sg=next(x for x in b['backend_check']['request'] if x['stage']=='DESTINATION_SG_INGRESS')
    assert sg['status']==('ALLOW_CANDIDATE' if match else 'BLOCKED') and r['session_status']=='UNKNOWN'
    if match: assert sg['reason']=='MATCHING_IPV4_PREFIX_LIST_RULE'

def test_h1c_service_reverse_only():
    e,pl=h1c_inputs(route_side=0);pl['prefix_lists'][0]['entries']=['10.0.1.70/32']
    r=h1c_run(e,pl);leg=r['branches'][0]['backend_check'];assert leg['request_status']=='CONDITIONAL_CANDIDATE' and leg['response_status']=='BLOCKED' and leg['conditional_first_response_stop']=='LOCAL_ROUTE' and r['session_status']=='UNKNOWN'

def test_h1c_service_malformed():
    e,_=h1c_inputs()
    with pytest.raises(ValueError): run(e,prefix_list_raw=b'{}')

@pytest.mark.parametrize('optin',[False,True])
def test_h1c_service_propagation(optin):
    e,pl=h1c_inputs(propagation=True); r=h1c_run(e,pl if optin else None);leg=r['branches'][0]['backend_check'];route=next(x for x in leg['request'] if x['stage']=='LOCAL_ROUTE')
    assert route['status']=='UNKNOWN' and route['reason']=='ROUTE_PROPAGATION_NOT_IN_SCOPE' and r['status']=='UNKNOWN'

def test_h1c_service_profile_not_promoted():
    e,pl=h1c_inputs(route_side=1);e[4]['profile']['proxy_mode']='ipvs';r=h1c_run(e,pl)
    assert r['branches'][0]['backend_check'] is None and r['status']=='UNKNOWN' and r['target_selection']=='NOT_EVALUATED'
