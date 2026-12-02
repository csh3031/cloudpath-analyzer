"""Restricted YAML candidate contract and existing EKS request parity."""
import json
import pytest
import yaml
from backend.iac.kubernetes_yaml import restricted, declaration_input, _load_yaml
from backend.iac.managed_service_eks import read_eks_request
from backend.iac.managed_service_eks_policy import read_eks_policy
from test_iac_managed_service_eks import query as workload_query, run as workload_run
from test_iac_managed_service_eks_policy import query as policy_query, run as policy_run, policy
from test_iac_managed_service_eks_binding_policy import bound
from test_iac_managed_service_eks_native_fields import native
from backend.iac.kubernetes_yaml import LIMIT, DEPTH, NODES, DOCS

def probe_cases(y):
    prefix='apiVersion: v1\nkind: Pod\n'
    good={
      'plain':(prefix+'metadata:\n  name: demo\n  labels: {app: demo, enabled: "true"}\nspec: {port: 80, enabled: true, x: null}',[{'apiVersion':'v1','kind':'Pod','metadata':{'name':'demo','labels':{'app':'demo','enabled':'true'}},'spec':{'port':80,'enabled':True,'x':None}}]),
      'multi':(prefix+'---\napiVersion: v1\nkind: Namespace\n',[{'apiVersion':'v1','kind':'Pod'},{'apiVersion':'v1','kind':'Namespace'}]),
      'list':('apiVersion: v1\nkind: List\nitems: [{apiVersion: v1, kind: Pod}]',[{'apiVersion':'v1','kind':'List','items':[{'apiVersion':'v1','kind':'Pod'}]}]),
      'quoted':(prefix+'x: "yes"\ny: "012"\nz: "2026-12-01"',[{'apiVersion':'v1','kind':'Pod','x':'yes','y':'012','z':'2026-12-01'}]),
    }
    bad={'duplicate':prefix+'kind: Service','nested_duplicate':prefix+'x: {a: 1, a: 2}','anchor':prefix+'x: &a hello','alias':prefix+'x: *a','merge':prefix+'x: {"<<": {a: b}}','custom_tag':prefix+'x: !custom hello','explicit_tag':prefix+'x: !!str hello','nonstring_key':prefix+'x: {1: a}','complex_key':prefix+'x: {? [a,b]: c}','boolean_key':prefix+'x: {true: a}','implicit_yes':prefix+'x: yes','implicit_octal':prefix+'x: 012','implicit_date':prefix+'x: 2026-12-01','implicit_float':prefix+'x: 1.5','implicit_exponent':prefix+'x: 1e3','implicit_nan':prefix+'x: .nan','empty_scalar':prefix+'x:','missing_type':'metadata: {name: a}','empty_doc':prefix+'---\n','root_array':'[a,b]','empty':'','size':prefix+'x: '+('a'*LIMIT),'depth':prefix+'x: '+'['*(DEPTH+1)+'0'+']'*(DEPTH+1),'nodes':prefix+'x: ['+','.join(['0']*(NODES+1))+']','documents':('---\n'+prefix)*(DOCS+1),'directive':'%YAML 1.1\n---\n'+prefix,'malformed':prefix+'x: [','invalid_type':'apiVersion: true\nkind: Pod'}
    results={}
    for k,(raw,want) in good.items():
        try: results[k]='PASS' if restricted(raw,y)==want else 'FAIL'
        except Exception: results[k]='FAIL'
    for k,raw in bad.items():
        try: restricted(raw,y); results[k]='FAIL'
        except (ValueError,y.YAMLError): results[k]='PASS'
        except Exception: results[k]='FAIL'
    return results


# The target regression preflight enforces the exact installed version. In local
# construction, the pure parser contract can be inspected with an older version.
@pytest.fixture(scope='module')
def restricted_results():
    return probe_cases(yaml)


@pytest.mark.parametrize('case', ['plain','multi','list','quoted','duplicate','nested_duplicate','anchor','alias','merge','custom_tag','explicit_tag','nonstring_key','complex_key','boolean_key','implicit_yes','implicit_octal','implicit_date','implicit_float','implicit_exponent','implicit_nan','empty_scalar','missing_type','empty_doc','root_array','empty','size','depth','nodes','documents','directive','malformed','invalid_type'])
def test_restricted_contract(case, restricted_results):
    assert restricted_results[case]=='PASS'


def test_exact_version():
    assert _load_yaml().__version__=='6.0.4'


def test_reject_wrong_version(monkeypatch):
    import backend.iac.kubernetes_yaml as mod
    monkeypatch.setattr(mod,'version',lambda _: '6.0.3')
    with pytest.raises(ValueError): declaration_input({'yaml':'apiVersion: v1\nkind: Pod'})


def wrap(*docs):
    # JSON is a valid restricted YAML syntax; use native block YAML for one
    # request separately. Avoid emitter aliases and implicit scalar ambiguity.
    return {'yaml':'\n---\n'.join(json.dumps(d,ensure_ascii=False) for d in docs)}


@pytest.mark.parametrize('profile',['service','workloads','both','list','block'])
def test_workload_parity(profile):
    q=workload_query();want=workload_run(q)
    if profile in ('service','both'): q['service']=wrap(q['service'])
    if profile in ('workloads','both'): q['workloads']=wrap(*q['workloads'])
    if profile=='list': q['workloads']=wrap({'apiVersion':'v1','kind':'List','items':q['workloads']})
    if profile=='block': q['service']={'yaml':'apiVersion: v1\nkind: Service\nmetadata: {name: private-service, namespace: test}\nspec: {selector: {app: private-label}, ports: [{port: 80, targetPort: http}]}' }
    assert workload_run(q)==want


@pytest.mark.parametrize('profile',['source','destination','namespaces','policies','all','bound','empty-list'])
def test_policy_parity(profile):
    q=bound() if profile=='bound' else policy_query()
    if profile!='empty-list': q['networkPolicies']=[policy('private-deny',q['destination']['metadata']['namespace'],'Ingress',[])]
    want=policy_run(q)
    for f in ('source','destination'):
        if profile in (f,'all'):q[f]=wrap(q[f])
    if profile in ('namespaces','all'):q['namespaces']=wrap(*(native(n) for n in q['namespaces']))
    if profile in ('policies','all'):q['networkPolicies']=wrap(*q['networkPolicies'])
    if profile=='bound':q['service_binding']['service']=wrap(q['service_binding']['service'])
    if profile=='empty-list':q['networkPolicies']=wrap({'apiVersion':'v1','kind':'List','items':[]})
    assert policy_run(q)==want


@pytest.mark.parametrize('case',['wrapper-extra','wrapper-type','duplicate','wrong-kind','multi-single','mixed-list','nested-list','invalid-tag'])
def test_reject_invalid_declaration(case):
    q=workload_query();svc=q['service'];pod=q['workloads'][0]
    if case=='wrapper-extra':q['service']={**wrap(svc),'other':True}
    elif case=='wrapper-type':q['service']={'yaml':42}
    elif case=='duplicate':q['workloads']=wrap(pod,pod)
    elif case=='wrong-kind':q['workloads']=wrap(svc)
    elif case=='multi-single':q['service']=wrap(svc,svc)
    elif case=='mixed-list':q['workloads']=wrap({'apiVersion':'v1','kind':'List','items':[pod]},pod)
    elif case=='nested-list':q['workloads']=wrap({'apiVersion':'v1','kind':'List','items':[{'apiVersion':'v1','kind':'List','items':[pod]}]})
    elif case=='invalid-tag':q['service']={'yaml':'apiVersion: v1\nkind: !private Service'}
    with pytest.raises(ValueError):read_eks_request(json.dumps(q).encode())
