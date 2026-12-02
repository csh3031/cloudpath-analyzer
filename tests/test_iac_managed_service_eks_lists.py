"""Native Kubernetes List input parity; no API listing or completeness proof."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.managed_service_eks import read_eks_request
from backend.iac.managed_service_eks_policy import read_eks_policy
from backend.iac.managed_service_web import analyze_managed_service_upload
from test_iac_managed_service_eks import query as workload_query, run as workload_run, deployment
from test_iac_managed_service_eks_policy import query as policy_query, run as policy_run, policy
from test_iac_managed_service_eks_binding_policy import bound
from test_iac_managed_service_eks_native_fields import native
from test_iac_managed_service_web import entry


def envelope(items, kind='List', version='v1'):
    return {'apiVersion':version,'kind':kind,'items':copy.deepcopy(items)}


@pytest.mark.parametrize('profile',['generic','pod','deployment','mixed','empty','empty-meta'])
def test_workload_list_parity(profile):
    q=workload_query();kind,version='List','v1'
    if profile=='pod':kind='PodList'
    elif profile=='deployment':
        deployment(q);kind,version='DeploymentList','apps/v1'
    elif profile=='mixed':q['workloads']+=deployment(workload_query())['workloads']
    elif profile=='empty':q['workloads']=[]
    expected=workload_run(q)
    q['workloads']=envelope(q['workloads'],kind,version)
    if profile=='empty-meta':q['workloads']['metadata']={}
    assert workload_run(q)==expected


@pytest.mark.parametrize('profile',['generic','typed','mixed','empty-policy','bound'])
@pytest.mark.parametrize('allow',[True,False])
def test_policy_list_parity(profile,allow):
    q=bound() if profile=='bound' else policy_query()
    if profile!='empty-policy':
        q['networkPolicies']=[policy('private-policy',q['destination']['metadata']['namespace'],'Ingress',[{}] if allow else [])]
    expected=policy_run(q)
    if profile!='mixed':q['namespaces']=envelope([native(n) for n in q['namespaces']], 'NamespaceList' if profile=='typed' else 'List')
    q['networkPolicies']=envelope(q['networkPolicies'],'NetworkPolicyList' if profile=='typed' else 'List','networking.k8s.io/v1' if profile=='typed' else 'v1')
    assert policy_run(q)==expected


@pytest.mark.parametrize('case',['version','kind','wrong-typed-item','missing-type','nested','secret','metadata','extra','items-object','item-scalar','too-many','duplicate','non-string-type','bool-metadata'])
def test_workload_list_rejection(case):
    q=workload_query();e=envelope(q['workloads']);q['workloads']=e
    if case=='version':e['apiVersion']='apps/v1'
    elif case=='kind':e['kind']='SecretList'
    elif case=='wrong-typed-item':e['kind']='PodList';e['items']=deployment(workload_query())['workloads']
    elif case=='missing-type':del e['items'][0]['kind']
    elif case=='nested':e['items']=[envelope(e['items'])]
    elif case=='secret':e['items'][0]['kind']='Secret'
    elif case=='metadata':e['metadata']={'continue':'private-token'}
    elif case=='extra':e['extra']=True
    elif case=='items-object':e['items']={}
    elif case=='item-scalar':e['items']=[1]
    elif case=='too-many':e['items']*=51
    elif case=='duplicate':e['items']*=2
    elif case=='non-string-type':e['kind']=[]
    elif case=='bool-metadata':e['metadata']=False
    with pytest.raises(ValueError):read_eks_request(json.dumps(q).encode())


@pytest.mark.parametrize('case',['namespace-normalized-item','namespace-duplicate','namespace-wrong-list','namespace-empty','policy-wrong-version','policy-duplicate','policy-wrong-item','policy-limit','policy-list-metadata','policy-nested'])
def test_policy_list_rejection(case):
    q=policy_query();ns=envelope([native(n) for n in q['namespaces']]);p=envelope([policy('private-policy','server','Ingress',[])])
    q.update(namespaces=ns,networkPolicies=p)
    if case=='namespace-normalized-item':ns['items']=[q['namespaces']['items'][0]['metadata']]
    elif case=='namespace-duplicate':ns['items'].append(copy.deepcopy(ns['items'][0]))
    elif case=='namespace-wrong-list':ns['kind']='PodList'
    elif case=='namespace-empty':ns['items']=[]
    elif case=='policy-wrong-version':p.update(kind='NetworkPolicyList',apiVersion='v1')
    elif case=='policy-duplicate':p['items']*=2
    elif case=='policy-wrong-item':p['items']=[ns['items'][0]]
    elif case=='policy-limit':p['items']*=51
    elif case=='policy-list-metadata':p['metadata']={'resourceVersion':'private-version'}
    elif case=='policy-nested':p['items']=[envelope(p['items'])]
    with pytest.raises(ValueError):read_eks_policy(json.dumps(q).encode())


@pytest.mark.parametrize('kind',['EKS_WORKLOAD','EKS_POLICY'])
def test_web_list_parity(monkeypatch,kind):
    q=workload_query() if kind=='EKS_WORKLOAD' else bound()
    expected=workload_run(q) if kind=='EKS_WORKLOAD' else policy_run(q)
    if kind=='EKS_WORKLOAD':q['workloads']=envelope(q['workloads'])
    else:
        q['namespaces']=envelope([native(n) for n in q['namespaces']]);q['networkPolicies']=envelope(q['networkPolicies'])
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    b={'input_identity':'ctx','mode':'HCL_ROOT','operation':kind,'files':[entry('root.tf',b'{"resource":[{"aws_eks_cluster":{"a":{}}}]}')],'request_json':json.dumps(q)}
    assert analyze_managed_service_upload(b,'ctx')['evaluation']==expected
    assert 'private-' not in repr(analyze_managed_service_upload(b,'ctx'))
    with pytest.raises(ValueError):analyze_managed_service_upload(b,'changed')
