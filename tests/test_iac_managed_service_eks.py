import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.managed_service_eks import evaluate_hcl_eks_workload, read_eks_request
from backend.iac.managed_service_web import analyze_managed_service_upload
from test_iac_managed_services import r
from test_iac_managed_service_web import entry


def query():
    return {'kind':'EKS_WORKLOAD','address':'aws_eks_cluster.a','assume_cluster_association':True,'service_port':80,
            'service':{'apiVersion':'v1','kind':'Service','metadata':{'name':'private-service','namespace':'test'},'spec':{'selector':{'app':'private-label'},'ports':[{'port':80,'targetPort':'http'}]}},
            'workloads':[{'apiVersion':'v1','kind':'Pod','metadata':{'name':'private-pod','namespace':'test','labels':{'app':'private-label'}},'spec':{'containers':[{'name':'web','image':'private-image','env':[{'name':'secret','value':'private-value'}],'ports':[{'name':'http','containerPort':8080}]}]}}]}


def raw(q):return json.dumps(q).encode()


def run(q=None, resources=None):
    o=evaluate_hcl_eks_workload([r('aws_eks_cluster.a')] if resources is None else resources,raw(query() if q is None else q))
    assert o['complete'] is False and o['authorization_status']=='UNKNOWN' and o['connectivity_status']=='NOT_EVALUATED' and o['endpoint_registration']=='NOT_OBSERVED' and o['inventory_registration']=='NOT_PERFORMED'
    assert 'private-' not in repr(o)
    return o


def test_named_port_candidate():
    o=run();assert o['status']=='WORKLOAD_BINDING_CANDIDATES' and o['candidates']==[{'workload_index':0,'kind':'Pod','target_port':8080}]


def deployment(q):
    p=q['workloads'][0];q['workloads'][0]={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':'private-deployment','namespace':'test'},'spec':{'replicas':2,'selector':{'matchLabels':p['metadata']['labels']},'template':{'metadata':{'labels':p['metadata']['labels']},'spec':p['spec']}}}
    return q


def test_deployment_candidate():
    o=run(deployment(query()));assert o['candidates']==[{'workload_index':0,'kind':'Deployment','target_port':8080}]


@pytest.mark.parametrize('case,reason',[
    ('association','CLUSTER_ASSOCIATION_NOT_ASSERTED'),('cluster','EKS_CLUSTER_DECLARATION_UNAVAILABLE'),('provider','EKS_CLUSTER_DECLARATION_UNAVAILABLE'),
    ('namespace','NO_SELECTOR_MATCH_CANDIDATE'),('selector','NO_SELECTOR_MATCH_CANDIDATE'),('empty','NO_SELECTOR_MATCH_CANDIDATE'),
    ('external','SERVICE_PROFILE_UNSUPPORTED'),('dual','SERVICE_PROFILE_UNSUPPORTED'),('affinity','SERVICE_PROFILE_UNSUPPORTED'),('notready','SERVICE_PROFILE_UNSUPPORTED'),
    ('udp','SERVICE_TCP_PORT_UNCONFIRMED'),('duplicate_port','SERVICE_TCP_PORT_UNCONFIRMED'),('absent_port','SERVICE_TCP_PORT_UNCONFIRMED'),
    ('missing_named','WORKLOAD_DECLARATION_INCOMPLETE'),('ambiguous_named','WORKLOAD_DECLARATION_INCOMPLETE'),('hostnetwork','WORKLOAD_DECLARATION_INCOMPLETE'),
    ('hostport','WORKLOAD_DECLARATION_INCOMPLETE'),('controller','WORKLOAD_DECLARATION_INCOMPLETE'),('zero','NO_SELECTOR_MATCH_CANDIDATE')])
def test_unknown(case,reason):
    q=query();rs=[r('aws_eks_cluster.a')];s=q['service']['spec'];w=q['workloads'][0];c=w['spec']['containers'][0]
    if case=='association':q['assume_cluster_association']=False
    elif case=='cluster':rs=[]
    elif case=='provider':rs=[r('aws_eks_cluster.a',provider='${aws.other}')]
    elif case=='namespace':w['metadata']['namespace']='other'
    elif case=='selector':w['metadata']['labels']={'app':'other'}
    elif case=='empty':q['workloads']=[]
    elif case=='external':s['type']='ExternalName'
    elif case=='dual':s['ipFamilies']=['IPv4','IPv6']
    elif case=='affinity':s['sessionAffinity']='ClientIP'
    elif case=='notready':s['publishNotReadyAddresses']=True
    elif case=='udp':s['ports'][0]['protocol']='UDP'
    elif case=='duplicate_port':s['ports'].append(copy.deepcopy(s['ports'][0]))
    elif case=='absent_port':q['service_port']=81
    elif case=='missing_named':c['ports']=[]
    elif case=='ambiguous_named':c['ports'].append(copy.deepcopy(c['ports'][0]))
    elif case=='hostnetwork':w['spec']['hostNetwork']=True
    elif case=='hostport':c['ports'][0]['hostPort']=8080
    elif case=='controller':deployment(q);q['workloads'][0]['spec']['selector']={'matchExpressions':[]}
    elif case=='zero':deployment(q);q['workloads'][0]['spec']['replicas']=0
    o=run(q,rs);assert o['status']=='UNKNOWN' and o['reason']==reason


@pytest.mark.parametrize('case',['missing_ns','empty_selector','duplicate','extra','bad_port','bool_port','invalid_workload','secret_kind','bad_address','oversize','duplicate_json'])
def test_reject(case):
    q=query()
    if case=='missing_ns':del q['service']['metadata']['namespace']
    elif case=='empty_selector':q['service']['spec']['selector']={}
    elif case=='duplicate':q['workloads']*=2
    elif case=='extra':q['endpointSlices']=[]
    elif case=='bad_port':q['service']['spec']['ports'][0]['targetPort']=0
    elif case=='bool_port':q['service_port']=True
    elif case=='invalid_workload':q['workloads'][0]['kind']='StatefulSet'
    elif case=='secret_kind':q['service']['kind']='Secret'
    elif case=='bad_address':q['address']='aws_instance.a'
    elif case=='oversize':q['workloads'][0]['spec']['containers'][0]['image']='x'*17000
    b=raw(q) if case!='duplicate_json' else b'{"kind":"EKS_WORKLOAD","kind":"EKS_WORKLOAD"}'
    with pytest.raises(ValueError):read_eks_request(b)


def test_numeric_port_not_listener_assertion():
    q=query();q['service']['spec']['ports'][0]['targetPort']=9090;q['workloads'][0]['spec']['containers'][0]['ports']=[]
    assert run(q)['candidates'][0]['target_port']==9090


def test_mixed_candidates_not_complete():
    q=query();w=copy.deepcopy(q['workloads'][0]);w['metadata']['name']='other';w['spec']['hostNetwork']=True;q['workloads'].append(w)
    o=run(q);assert o['status']=='UNKNOWN' and len(o['candidates'])==1 and o['unresolved_workload_count']==1


def test_web_hcl(monkeypatch):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));q=query()
    b={'input_identity':'ctx','mode':'HCL_ROOT','operation':'EKS_WORKLOAD','files':[entry('root.tf',raw({'resource':[{'aws_eks_cluster':{'a':{}}}]}))],'request_json':raw(q).decode()}
    o=analyze_managed_service_upload(b,'ctx');assert o['evaluation']==run(q) and o['layer']=='HYPOTHETICAL'
    with pytest.raises(ValueError):analyze_managed_service_upload(dict(b,mode='PLAN'),'ctx')
    with pytest.raises(ValueError):analyze_managed_service_upload(b,'stale')


def test_actual_hcl_parser():
    b={'input_identity':'ctx','mode':'HCL_ROOT','operation':'EKS_WORKLOAD','files':[entry('root.tf',b'resource "aws_eks_cluster" "a" {}')],'request_json':raw(query()).decode()}
    assert analyze_managed_service_upload(b,'ctx')['evaluation']['status']=='WORKLOAD_BINDING_CANDIDATES'
