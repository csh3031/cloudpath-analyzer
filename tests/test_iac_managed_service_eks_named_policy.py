"""Declaration-only named-port policy regression; existing evidence default is unchanged."""
import pytest
from backend.aws.eks_session_evidence import port_match, rule_match
from test_iac_managed_service_eks_policy import query, policy, run


def port(n=8080, name='http', proto='TCP'):
    return {'containerPort':n,'name':name,'protocol':proto}


@pytest.mark.parametrize('direction,ns',[('Ingress','server'),('Egress','client')])
@pytest.mark.parametrize('ports,expected',[
    ([port()], 'ALLOW_CANDIDATE'),
    ([port(9090)], 'BLOCKED'),
    ([], 'UNKNOWN'),
    ([port(name='other')], 'UNKNOWN'),
    ([port(proto='UDP')], 'UNKNOWN'),
    ([port(),port(9090)], 'UNKNOWN'),
    ([port(),port(proto='UDP')], 'UNKNOWN'),
])
def test_destination_declaration(direction,ns,ports,expected):
    q=query(); q['source']['spec']['containers'][0]['ports']=[port()]
    q['destination']['spec']['containers'][0]['ports']=ports
    q['networkPolicies']=[policy('private-named',ns,direction,[{'ports':[{'port':'http'}]}])]
    assert run(q)['policy_prediction']==expected


def test_deployment_named_port():
    q=query(); p=q['destination'];p['spec']['containers'][0]['ports']=[port()]
    q['destination']={'apiVersion':'apps/v1','kind':'Deployment','metadata':p['metadata'],'spec':{'selector':{'matchLabels':p['metadata']['labels']},'template':{'metadata':{'labels':p['metadata']['labels']},'spec':p['spec']}}}
    q['networkPolicies']=[policy('private-named','server','Ingress',[{'ports':[{'port':'http'}]}])]
    assert run(q)['policy_prediction']=='ALLOW_CANDIDATE'


def test_duplicate_across_containers():
    q=query(); q['destination']['spec']['containers']=[{'name':'one','ports':[port()]},{'name':'two','ports':[port()]}]
    q['networkPolicies']=[policy('private-named','server','Ingress',[{'ports':[{'port':'http'}]}])]
    assert run(q)['policy_prediction']=='UNKNOWN'


def test_numeric_allow_over_unresolved_name():
    q=query();q['networkPolicies']=[policy('private-named','server','Ingress',[{'ports':[{'port':'http'},{'port':8080}]}])]
    assert run(q)['policy_prediction']=='ALLOW_CANDIDATE'


def test_observed_default_and_external_scope_unchanged():
    dst={'spec':{'containers':[{'name':'web','ports':[port()]}]}}
    assert port_match({'port':'http'},dst,8080) is None
    assert port_match({'port':'http'},dst,8080,resolve_named_ports=True) is True
    assert rule_match({'ports':[{'port':'http'}]}, {}, {}, 'server','Egress',dst,8080,external_ip='192.0.2.1',resolve_named_ports=True) is None


def test_named_port_with_unsupported_ipblock_remains_unknown():
    q=query();q['destination']['spec']['containers'][0]['ports']=[port()]
    q['networkPolicies']=[policy('private-named','server','Ingress',[{'ports':[{'port':'http'}],'from':[{'ipBlock':{'cidr':'10.0.0.0/8'}}]}])]
    assert run(q)['policy_prediction']=='UNKNOWN'
