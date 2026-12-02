import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.managed_service_eks_policy import evaluate_hcl_eks_policy,read_eks_policy
from backend.iac.managed_service_web import analyze_managed_service_upload
from test_iac_managed_services import r
from test_iac_managed_service_web import entry


def pod(n,ns):
    return {'apiVersion':'v1','kind':'Pod','metadata':{'name':n,'namespace':ns,'labels':{'app':n}},'spec':{'containers':[{'name':'web','env':[{'name':'secret','value':'private-value'}]}]}}


def query():
    return {'kind':'EKS_POLICY','address':'aws_eks_cluster.a','assumptions':dict(cluster_association=True,complete_policy_set=True,complete_namespace_and_pod_labels=True,direct_pod_tcp=True),'namespaces':[{'name':n,'labels':{'kubernetes.io/metadata.name':n,'team':n}} for n in ('client','server')],'source':pod('private-client','client'),'destination':pod('private-server','server'),'destination_port':8080,'networkPolicies':[]}


def policy(name,ns,direction,rules,sel=None):
    return {'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':name,'namespace':ns},'spec':{'podSelector':sel or {},'policyTypes':[direction],direction.lower():rules}}


def run(q=None,resources=None):
    o=evaluate_hcl_eks_policy([r('aws_eks_cluster.a')] if resources is None else resources,json.dumps(q or query()).encode())
    assert o['authorization_status']=='UNKNOWN' and o['connectivity_status']=='NOT_EVALUATED' and o['enforcement']=='NOT_OBSERVED' and o['runtime_state']=='NOT_OBSERVED' and o['complete'] is False and o['inventory_registration']=='NOT_PERFORMED'
    assert 'private-' not in repr(o)
    return o


def test_no_isolation():
    o=run();assert o['policy_prediction']=='ALLOW_CANDIDATE' and [d['reason'] for d in o['directions']]==['NO_POLICY_ISOLATION']*2


@pytest.mark.parametrize('direction,ns,index',[('Ingress','server',1),('Egress','client',0)])
def test_isolation(direction,ns,index):
    q=query();q['networkPolicies']=[policy('private-deny',ns,direction,[])];o=run(q);assert o['policy_prediction']=='BLOCKED' and o['directions'][index]['status']=='BLOCKED'


@pytest.mark.parametrize('case,expected',[('both','ALLOW_CANDIDATE'),('egress-block','BLOCKED'),('ingress-block','BLOCKED'),('wrong-namespace','BLOCKED'),('wrong-pod','BLOCKED'),('range','ALLOW_CANDIDATE'),('udp','BLOCKED'),('named','UNKNOWN'),('cidr','UNKNOWN'),('additive','ALLOW_CANDIDATE'),('unselected','ALLOW_CANDIDATE'),('empty-peer','ALLOW_CANDIDATE'),('match-expression','ALLOW_CANDIDATE'),('same-ns-only','BLOCKED'),('blocked-and-unknown','BLOCKED')])
def test_rules(case,expected):
    q=query(); p=policy('private-in','server','Ingress',[{'from':[{'namespaceSelector':{'matchLabels':{'team':'client'}},'podSelector':{'matchLabels':{'app':'private-client'}}}],'ports':[{'port':8080}]}]);e=policy('private-out','client','Egress',[{}]);q['networkPolicies']=[p,e]; rule=p['spec']['ingress'][0]
    if case=='egress-block':e['spec']['egress']=[]
    elif case=='ingress-block':p['spec']['ingress']=[]
    elif case=='wrong-namespace':rule['from'][0]['namespaceSelector']['matchLabels']['team']='server'
    elif case=='wrong-pod':rule['from'][0]['podSelector']['matchLabels']['app']='other'
    elif case=='range':rule['ports']=[{'port':8000,'endPort':8100}]
    elif case=='udp':rule['ports']=[{'port':8080,'protocol':'UDP'}]
    elif case=='named':rule['ports']=[{'port':'http'}]
    elif case=='cidr':rule['from']=[{'ipBlock':{'cidr':'10.0.0.0/8'}}]
    elif case=='additive':q['networkPolicies'].append(policy('private-deny','server','Ingress',[]))
    elif case=='unselected':p['spec']['podSelector']={'matchLabels':{'app':'other'}};p['spec']['ingress']=[]
    elif case=='empty-peer':rule['from']=[{}]
    elif case=='match-expression':rule['from'][0]['podSelector']={'matchExpressions':[{'key':'app','operator':'In','values':['private-client']}]}
    elif case=='same-ns-only':del rule['from'][0]['namespaceSelector']
    elif case=='blocked-and-unknown':rule['ports']=[{'port':'http'}];e['spec']['egress']=[]
    assert run(q)['policy_prediction']==expected


@pytest.mark.parametrize('key',list(query()['assumptions']))
def test_hypotheses(key):
    q=query();q['assumptions'][key]=False;o=run(q);assert o['status']=='UNKNOWN' and o['directions']==[]


@pytest.mark.parametrize('case',['duplicate-policy','duplicate-namespace','namespace-label','missing-namespace','same-pod','bad-port','bool-assumption','invalid-selector','types','combined-block','invalid-range','unknown-field','duplicate-json','invalid-cidr'])
def test_invalid(case):
    q=query();p=policy('private-in','server','Ingress',[{}]);q['networkPolicies']=[p]
    if case=='duplicate-policy':q['networkPolicies'].append(copy.deepcopy(p))
    elif case=='duplicate-namespace':q['namespaces'].append(copy.deepcopy(q['namespaces'][0]))
    elif case=='namespace-label':q['namespaces'][0]['labels']={}
    elif case=='missing-namespace':q['namespaces'].pop()
    elif case=='same-pod':q['destination']=q['source']
    elif case=='bad-port':q['destination_port']=True
    elif case=='bool-assumption':q['assumptions']['cluster_association']=1
    elif case=='invalid-selector':p['spec']['podSelector']={'matchExpressions':[{'key':'app','operator':'In','values':[]}]}
    elif case=='types':p['spec']['policyTypes']=['Egress']
    elif case=='combined-block':p['spec']['ingress']=[{'from':[{'ipBlock':{'cidr':'10.0.0.0/8'},'podSelector':{}}]}]
    elif case=='invalid-range':p['spec']['ingress']=[{'ports':[{'port':8000,'endPort':10}]}]
    elif case=='unknown-field':p['spec']['other']=True
    elif case=='invalid-cidr':p['spec']['ingress']=[{'from':[{'ipBlock':{'cidr':'not-cidr'}}]}]
    raw=json.dumps(q).encode() if case!='duplicate-json' else b'{"kind":"EKS_POLICY","kind":"EKS_POLICY"}'
    with pytest.raises(ValueError):read_eks_policy(raw)


def test_missing_cluster():assert run(resources=[])['reason']=='EKS_CLUSTER_DECLARATION_UNAVAILABLE'


def test_host_network():
    q=query();q['source']['spec']['hostNetwork']=True;assert run(q)['reason']=='WORKLOAD_DECLARATION_INCOMPLETE'


def test_deployment_template():
    q=query();p=q['source'];q['source']={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':'private-deploy','namespace':'client'},'spec':{'selector':{'matchLabels':p['metadata']['labels']},'template':{'metadata':{'labels':p['metadata']['labels']},'spec':p['spec']}}};assert run(q)['policy_prediction']=='ALLOW_CANDIDATE'


def test_web(monkeypatch):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));q=query()
    b={'input_identity':'ctx','mode':'HCL_ROOT','operation':'EKS_POLICY','files':[entry('root.tf',b'{"resource":[{"aws_eks_cluster":{"a":{}}}]}')],'request_json':json.dumps(q)}
    assert analyze_managed_service_upload(b,'ctx')['evaluation']==run(q)
    with pytest.raises(ValueError):analyze_managed_service_upload(dict(b,mode='PLAN'),'ctx')
    with pytest.raises(ValueError):analyze_managed_service_upload(b,'stale')


def test_actual_parser():
    q=query();b={'input_identity':'ctx','mode':'HCL_ROOT','operation':'EKS_POLICY','files':[entry('root.tf',b'resource "aws_eks_cluster" "a" {}')],'request_json':json.dumps(q)}
    assert analyze_managed_service_upload(b,'ctx')['evaluation']['policy_prediction']=='ALLOW_CANDIDATE'
