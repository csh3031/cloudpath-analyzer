"""Bounded declaration input parity, not Kubernetes admission or runtime."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from test_iac_managed_service_eks_policy import query as policy_query, run as policy_run, policy
from test_iac_managed_service_eks import query as workload_query, run as workload_run
from test_iac_managed_service_eks_binding_policy import bound
from test_iac_managed_service_web import entry
from backend.iac.managed_service_eks_policy import read_eks_policy
from backend.iac.managed_service_web import analyze_managed_service_upload


def native(ns):
    return {'apiVersion':'v1','kind':'Namespace','metadata':copy.deepcopy(ns)}


@pytest.mark.parametrize('profile',['native','mixed','empty-spec'])
@pytest.mark.parametrize('allow',[True,False])
def test_namespace_parity(profile,allow):
    q=policy_query()
    q['networkPolicies']=[policy('private-in','server','Ingress',[{'from':[{'namespaceSelector':{'matchLabels':{'team':'client' if allow else 'server'}}}]}])]
    expected=policy_run(q)
    q['namespaces']=[native(n) if profile!='mixed' or i==0 else n for i,n in enumerate(q['namespaces'])]
    if profile=='empty-spec':q['namespaces'][0]['spec']={}
    assert policy_run(q)==expected
    assert expected['policy_prediction']==('ALLOW_CANDIDATE' if allow else 'BLOCKED')


@pytest.mark.parametrize('case',['version','kind','spec','status','metadata-namespace','missing-label','wrong-label','mixed-duplicate'])
def test_namespace_rejection(case):
    q=policy_query();n=native(q['namespaces'][0]);q['namespaces'][0]=n
    if case=='version':n['apiVersion']='apps/v1'
    elif case=='kind':n['kind']='Secret'
    elif case=='spec':n['spec']={'finalizers':['kubernetes']}
    elif case=='status':n['status']={'phase':'Active'}
    elif case=='metadata-namespace':n['metadata']['namespace']='client'
    elif case=='missing-label':del n['metadata']['labels']['kubernetes.io/metadata.name']
    elif case=='wrong-label':n['metadata']['labels']['kubernetes.io/metadata.name']='other'
    elif case=='mixed-duplicate':q['namespaces'].append(copy.deepcopy(n['metadata']))
    with pytest.raises(ValueError):read_eks_policy(json.dumps(q).encode())


@pytest.mark.parametrize('fields',[{'clusterIP':'10.96.0.5'},{'clusterIP':'10.96.0.5','clusterIPs':['10.96.0.5']}])
def test_ipv4_service_parity(fields):
    q=workload_query();expected=workload_run(q);q['service']['spec'].update(fields)
    o=workload_run(q);assert o==expected and '10.96.0.5' not in repr(o)
    q=bound();expected=policy_run(q);q['service_binding']['service']['spec'].update(fields)
    assert policy_run(q)==expected and '10.96.0.5' not in repr(policy_run(q))


@pytest.mark.parametrize('fields',[{'clusterIP':'None'},{'clusterIP':''},{'clusterIP':'fd00::1'},{'clusterIP':'not-an-ip'},{'clusterIP':123},{'clusterIP':'0.0.0.0'},{'clusterIP':'224.0.0.1'},{'clusterIP':'127.0.0.1'},{'clusterIPs':['10.96.0.5']},{'clusterIP':'10.96.0.5','clusterIPs':['10.96.0.6']},{'clusterIP':'10.96.0.5','clusterIPs':['10.96.0.5','fd00::1']},{'clusterIP':'10.96.0.5','clusterIPs':[]},{'clusterIP':'10.96.0.5','clusterIPs':'10.96.0.5'}])
def test_unresolved_service_fields(fields):
    q=workload_query();q['service']['spec'].update(fields);o=workload_run(q)
    assert o['status']=='UNKNOWN' and o['reason']=='SERVICE_PROFILE_UNSUPPORTED' and o['candidates']==[]
    q=bound();q['service_binding']['service']['spec'].update(fields);o=policy_run(q)
    assert o['status']=='UNKNOWN' and o['reason']=='SERVICE_BINDING_UNRESOLVED' and o['directions']==[]


def test_web_native_binding(monkeypatch):
    q=bound();q['namespaces']=[native(n) for n in q['namespaces']];q['service_binding']['service']['spec'].update(clusterIP='10.96.0.5',clusterIPs=['10.96.0.5'])
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    b={'input_identity':'ctx','mode':'HCL_ROOT','operation':'EKS_POLICY','files':[entry('root.tf',b'{"resource":[{"aws_eks_cluster":{"a":{}}}]}')],'request_json':json.dumps(q)}
    assert analyze_managed_service_upload(b,'ctx')['evaluation']==policy_run(q)
    assert '10.96.0.5' not in repr(analyze_managed_service_upload(b,'ctx'))
    with pytest.raises(ValueError):analyze_managed_service_upload(b,'changed')
