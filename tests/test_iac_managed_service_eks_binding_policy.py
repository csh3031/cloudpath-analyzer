import copy
import json
import pytest
from test_iac_managed_service_eks_policy import query, run, policy
from backend.iac.managed_service_eks_policy import read_eks_policy


def bound():
    q=query()
    q['destination']['spec']['containers'][0]['ports']=[{'name':'http','containerPort':8080}]
    q['service_binding']={'service_port':80,'service':{'apiVersion':'v1','kind':'Service','metadata':{'name':'private-service','namespace':'server'},'spec':{'selector':{'app':'private-server'},'ports':[{'port':80,'targetPort':'http'}]}}}
    return q


@pytest.mark.parametrize('target',[8080,'http'])
@pytest.mark.parametrize('allowed',[True,False])
def test_bound_policy(target,allowed):
    q=bound();q['service_binding']['service']['spec']['ports'][0]['targetPort']=target
    q['networkPolicies']=[policy('private-policy','server','Ingress',[{'ports':[{'port':8080}]}] if allowed else [])]
    o=run(q)
    assert o['policy_prediction']==('ALLOW_CANDIDATE' if allowed else 'BLOCKED')
    assert o['reason']=='HYPOTHETICAL_SERVICE_BOUND_POD_POLICY_ONLY'
    assert o['service_binding']=={'status':'DECLARED_PORT_MATCH_CANDIDATE','service_port':80,'target_port':8080,'translation_status':'NOT_EVALUATED','endpoint_registration':'NOT_OBSERVED'}


@pytest.mark.parametrize('case,reason',[('selector','SERVICE_BINDING_UNRESOLVED'),('namespace','SERVICE_BINDING_UNRESOLVED'),('profile','SERVICE_BINDING_UNRESOLVED'),('missing-name','SERVICE_BINDING_UNRESOLVED'),('duplicate-name','SERVICE_BINDING_UNRESOLVED'),('duplicate-service-port','SERVICE_BINDING_UNRESOLVED'),('port-conflict','SERVICE_TARGET_PORT_CONFLICT'),('assumption','EXPLICIT_POLICY_HYPOTHESIS_REQUIRED'),('udp','SERVICE_BINDING_UNRESOLVED')])
def test_unresolved(case,reason):
    q=bound();s=q['service_binding']['service'];ports=q['destination']['spec']['containers'][0]['ports']
    if case=='selector':s['spec']['selector']['app']='other'
    elif case=='namespace':s['metadata']['namespace']='client'
    elif case=='profile':s['spec']['type']='ExternalName'
    elif case=='missing-name':ports.clear()
    elif case=='duplicate-name':ports.append({'name':'http','containerPort':8081})
    elif case=='duplicate-service-port':s['spec']['ports'].append(copy.deepcopy(s['spec']['ports'][0]))
    elif case=='port-conflict':q['destination_port']=8081
    elif case=='assumption':q['assumptions']['direct_pod_tcp']=False
    elif case=='udp':s['spec']['ports'][0]['protocol']='UDP'
    o=run(q);assert o['reason']==reason and o['policy_prediction']=='UNKNOWN' and o['directions']==[] and 'service_binding' not in o


@pytest.mark.parametrize('case',['missing','extra','bool','invalid-kind','bad-selector'])
def test_invalid_binding(case):
    q=bound();b=q['service_binding']
    if case=='missing':del b['service']
    elif case=='extra':b['assume_nat']=True
    elif case=='bool':b['service_port']=True
    elif case=='invalid-kind':b['service']['kind']='Pod'
    elif case=='bad-selector':b['service']['spec']['selector']={}
    with pytest.raises(ValueError):read_eks_policy(json.dumps(q).encode())


def test_direct_unchanged():
    q=bound();del q['service_binding'];o=run(q);assert o['reason']=='HYPOTHETICAL_TCP_NETWORK_POLICY_ONLY' and 'service_binding' not in o


def test_web_binding(monkeypatch):
    import sys
    from types import SimpleNamespace
    from backend.iac.managed_service_web import analyze_managed_service_upload
    from test_iac_managed_service_web import entry
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    q=bound();b={'input_identity':'ctx','mode':'HCL_ROOT','operation':'EKS_POLICY','files':[entry('root.tf',b'{"resource":[{"aws_eks_cluster":{"a":{}}}]}')],'request_json':json.dumps(q)}
    assert analyze_managed_service_upload(b,'ctx')['evaluation']==run(q)
    with pytest.raises(ValueError):analyze_managed_service_upload(dict(b,mode='PLAN'),'ctx')
