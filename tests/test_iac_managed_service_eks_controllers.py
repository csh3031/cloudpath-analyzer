"""Bounded controller templates are declarations, never scheduled Pod evidence."""
import pytest
from test_iac_managed_service_eks import query, run, deployment
from test_iac_managed_service_eks_policy import query as policy_query, run as policy_run, policy


def controller(w, kind, selector=None):
    labs=w['metadata']['labels']
    spec={'selector':selector if selector is not None else {'matchLabels':labs}, 'template':{'metadata':{'labels':labs},'spec':w['spec']}}
    if kind=='StatefulSet': spec['serviceName']='private-headless'
    return {'apiVersion':'apps/v1','kind':kind,'metadata':w['metadata'],'spec':spec}


@pytest.mark.parametrize('kind',['Deployment','StatefulSet','DaemonSet'])
@pytest.mark.parametrize('mode',['labels','expressions','both'])
def test_candidate(kind,mode):
    q=query(); w=q['workloads'][0]; sel={}
    if mode!='expressions': sel['matchLabels']=w['metadata']['labels']
    if mode!='labels': sel['matchExpressions']=[{'key':'app','operator':'In','values':['private-label']},{'key':'absent','operator':'DoesNotExist'}]
    q['workloads']=[controller(w,kind,sel)]
    assert run(q)['candidates']==[{'workload_index':0,'kind':kind,'target_port':8080}]


@pytest.mark.parametrize('kind',['Deployment','StatefulSet','DaemonSet'])
@pytest.mark.parametrize('sel',[{}, {'matchExpressions':[]}, {'matchExpressions':[{'key':'app','operator':'In','values':['other']}]}, {'matchExpressions':[{'key':'app','operator':'Exists','values':['other']}]}, {'matchLabels':{},'matchExpressions':[{'key':'absent','operator':'Exists'}]}])
def test_selector_fail_closed(kind,sel):
    q=query();q['workloads']=[controller(q['workloads'][0],kind,sel)]
    o=run(q);assert o['status']=='UNKNOWN' and o['reason']=='WORKLOAD_DECLARATION_INCOMPLETE' and not o['candidates']


@pytest.mark.parametrize('kind,field,value,reason',[('StatefulSet','replicas',0,'NO_SELECTOR_MATCH_CANDIDATE'),('StatefulSet','replicas',True,'WORKLOAD_DECLARATION_INCOMPLETE'),('StatefulSet','serviceName','','WORKLOAD_DECLARATION_INCOMPLETE'),('StatefulSet','volumeClaimTemplates',[],'WORKLOAD_DECLARATION_INCOMPLETE'),('DaemonSet','replicas',1,'WORKLOAD_DECLARATION_INCOMPLETE'),('DaemonSet','updateStrategy',{},'WORKLOAD_DECLARATION_INCOMPLETE')])
def test_controller_bounds(kind,field,value,reason):
    q=query();w=controller(q['workloads'][0],kind);w['spec'][field]=value;q['workloads']=[w]
    assert run(q)['reason']==reason


@pytest.mark.parametrize('kind',['StatefulSet','DaemonSet'])
@pytest.mark.parametrize('direction,namespace',[('Ingress','server'),('Egress','client')])
def test_policy_controller(kind,direction,namespace):
    q=policy_query(); p=q['destination'];p['spec']['containers'][0]['ports']=[{'name':'http','containerPort':8080}];q['destination']=controller(p,kind)
    q['source']=controller(q['source'],'DaemonSet')
    q['networkPolicies']=[policy('private-policy',namespace,direction,[{'ports':[{'port':'http'}]}])]
    assert policy_run(q)['policy_prediction']=='ALLOW_CANDIDATE'


@pytest.mark.parametrize('kind',['StatefulSet','DaemonSet'])
def test_policy_incomplete_template(kind):
    q=policy_query();q['destination']=controller(q['destination'],kind,{'matchExpressions':[]});o=policy_run(q)
    assert o['policy_prediction']=='UNKNOWN' and o['reason']=='WORKLOAD_DECLARATION_INCOMPLETE'


@pytest.mark.parametrize('kind',['StatefulSet','DaemonSet'])
def test_api_version_required(kind):
    q=query();w=controller(q['workloads'][0],kind);w['apiVersion']='v1';q['workloads']=[w]
    with pytest.raises(ValueError):run(q)
