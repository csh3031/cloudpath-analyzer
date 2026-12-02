import json
import pytest
from backend.iac.managed_services import project_hcl_services
from backend.models.service_config import valid_forward_weight
from test_iac_managed_services import r,plan,pm
from test_plan_adapter import row
from test_iac_managed_service_config import resource


def fixture(weights=(80,20), *, rule=False, source='hcl', action=None, target_protocol='HTTP'):
    is_plan=source=='plan'
    def ref(a):return 'private-'+a if is_plan else '${'+a+'.arn}'
    targets=[{'arn':ref('aws_lb_target_group.'+name),'weight':w} for name,w in zip(('z','a'),weights)]
    data=[('aws_lb.a',{'load_balancer_type':'application'}),('aws_lb_listener.a',{'load_balancer_arn':ref('aws_lb.a'),'port':443,'protocol':'HTTPS'})]
    target_action=action if action is not None else [{'type':'forward','forward':[{'target_group':targets}]}]
    if rule:
        data.append(('aws_lb_listener_rule.a',{'listener_arn':ref('aws_lb_listener.a'),'priority':10,'condition':[{'host_header':[{'values':['private.example']}]}],'action':target_action}))
    else:data[1][1]['default_action']=target_action
    for name in ('z','a'):
        data.append(('aws_lb_target_group.'+name,{'protocol':target_protocol,'port':80,'target_type':'ip','ip_address_type':'ipv4'}))
    if is_plan:
        doc=plan([row(*a.split('.'),dict(attrs,arn=ref(a))) for a,attrs in data]);return doc
    return [r(a,**attrs) for a,attrs in data]


def forward(data,rule=False,source='hcl'):
    m=pm(data) if source=='plan' else project_hcl_services(data)
    a='aws_lb_listener_rule.a' if rule else 'aws_lb_listener.a'
    result=resource(m,a)['forwarding_candidate']
    assert m['connectivity_status']=='NOT_EVALUATED' and m['authorization_status']=='NOT_EVALUATED'
    assert result['selection_status']=='NOT_EVALUATED' and result['runtime_state']=='NOT_OBSERVED'
    assert 'private-' not in repr(result) and 'private.example' not in repr(result)
    return result


@pytest.mark.parametrize('source',['hcl','plan'])
@pytest.mark.parametrize('rule',[False,True])
def test_weighted_order_preserves_binding(source,rule):
    o=forward(fixture(rule=rule,source=source),rule,source)
    assert o['status']=='FORWARD_CONFIGURATION_CANDIDATE'
    assert [(x['address'],x['configured_weight']) for x in o['targets']]==[('aws_lb_target_group.z',80),('aws_lb_target_group.a',20)]
    assert o['reason']==('RULE_CONDITIONAL' if rule else 'DEFAULT_ACTION_ONLY')
    if rule:assert o['condition_status']=='PRESENT_NOT_EVALUATED' and o['priority_candidate']==10


@pytest.mark.parametrize('weights,reason', [((0,0),'NO_POSITIVE_FORWARD_WEIGHT'),((True,1),'FORWARD_WEIGHT_OR_REFERENCE_UNRESOLVED'),((1000,1),'FORWARD_WEIGHT_OR_REFERENCE_UNRESOLVED'),((-1,1),'FORWARD_WEIGHT_OR_REFERENCE_UNRESOLVED'),((None,1),'FORWARD_WEIGHT_OR_REFERENCE_UNRESOLVED')])
def test_invalid_weights(weights,reason):
    o=forward(fixture(weights));assert o['status']=='UNKNOWN' and o['reason']==reason


def test_zero_weight_preserved_without_selection():
    o=forward(fixture((0,10)));assert o['status']=='FORWARD_CONFIGURATION_CANDIDATE'
    assert o['targets'][0]['weight_status']=='ZERO_WEIGHT'


def test_direct_unweighted():
    o=forward(fixture(action=[{'type':'forward','target_group_arn':'${aws_lb_target_group.a.arn}'}]))
    assert o['status']=='FORWARD_CONFIGURATION_CANDIDATE' and o['targets'][0]['configured_weight'] is None


@pytest.mark.parametrize('mutate,reason', [('duplicate','DUPLICATE_TARGET_REFERENCE'),('unresolved','TARGET_REFERENCE_UNRESOLVED'),('conflict','FORWARD_REFERENCE_CONFLICT'),('chain','ACTION_CHAIN_UNSUPPORTED'),('redirect','ACTION_NOT_FORWARD'),('missing_weight','FORWARD_WEIGHT_OR_REFERENCE_UNRESOLVED')])
def test_unresolved_forwarding(mutate,reason):
    data=fixture();acts=data[1].attributes['default_action'];groups=acts[0]['forward'][0]['target_group']
    if mutate=='duplicate':groups[1]['arn']=groups[0]['arn']
    elif mutate=='unresolved':groups[1]['arn']='${var.target}'
    elif mutate=='conflict':acts[0]['target_group_arn']=groups[0]['arn']
    elif mutate=='chain':acts.append({'type':'forward'})
    elif mutate=='redirect':acts[0]['type']='redirect'
    else:del groups[0]['weight']
    o=forward(data);assert o['status']=='UNKNOWN' and o['reason']==reason and o['targets']==[]


def test_incompatible_target_profile():
    o=forward(fixture(target_protocol='TCP'));assert o['status']=='UNKNOWN' and o['reason']=='TARGET_PROFILE_NOT_ESTABLISHED'
    assert all(x['profile']=='OUTSIDE_EVALUATOR_PROFILE' for x in o['targets'])


@pytest.mark.parametrize('mask',['after_sensitive','after_unknown'])
def test_plan_action_mask(mask):
    d=fixture(source='plan');d['resource_changes'][1]['change'][mask]={'default_action':[{'forward':True}]}
    assert forward(d,source='plan')['reason']=='ACTION_UNRESOLVED'


def test_plan_rule_mask():
    d=fixture(rule=True,source='plan');d['resource_changes'][2]['change']['after_sensitive']={'condition':True}
    assert forward(d,True,'plan')['reason']=='RULE_CONDITIONS_UNRESOLVED'


def test_rule_priority_missing():
    data=fixture(rule=True);del data[2].attributes['priority'];assert forward(data,True)['reason']=='RULE_PRIORITY_UNRESOLVED'


def test_restricted_hcl():
    data=fixture();data[1].attributes['count']=1;assert forward(data)['reason']=='ACTION_UNRESOLVED'


DOC=json.dumps({'Version':'2012-10-17','Statement':[{'Effect':'Deny','Principal':'*','Action':'s3:GetObject','Resource':'arn:aws:s3:::private-secret/*'}]})

@pytest.mark.parametrize('kind',['aws_s3_bucket_policy','aws_vpc_endpoint'])
@pytest.mark.parametrize('source',['hcl','plan'])
def test_policy_shape_only(kind,source):
    a=kind+'.a';m=project_hcl_services([r(a,policy=DOC)]) if source=='hcl' else pm(plan([row(kind,'a',{'policy':DOC})]))
    p=resource(m,a)['policy_candidate'];assert p=={'document_status':'DOCUMENT_SHAPE_CANDIDATE','authorization_status':'NOT_EVALUATED','attachment_status':'NOT_EVALUATED','complete':False}
    assert 'private-secret' not in repr(m)


@pytest.mark.parametrize('value',['{','{"Version":"2012-10-17","Version":"2012-10-17","Statement":[{}]}','${var.policy}',None])
def test_policy_unresolved(value):
    p=resource(project_hcl_services([r('aws_s3_bucket_policy.a',policy=value)]),'aws_s3_bucket_policy.a')['policy_candidate']
    assert p['document_status']=='UNRESOLVED_OR_UNSUPPORTED_DOCUMENT'


def test_policy_plan_mask_and_hcl_restriction():
    d=plan([row('aws_vpc_endpoint','a',{'policy':DOC})]);d['resource_changes'][0]['change']['after_sensitive']={'policy':True}
    assert resource(pm(d),'aws_vpc_endpoint.a')['policy_candidate']['document_status']=='SENSITIVE'
    assert resource(project_hcl_services([r('aws_vpc_endpoint.a',policy=DOC,for_each={})]),'aws_vpc_endpoint.a')['policy_candidate']['document_status']=='UNRESOLVED_DECLARATION_CONTEXT'


@pytest.mark.parametrize('kind',['aws_eks_cluster','aws_eks_node_group','aws_eks_fargate_profile'])
def test_no_eks_workload_inference(kind):
    a=kind+'.a';assert resource(project_hcl_services([r(a)]),a)['workload_candidate']['reason']=='KUBERNETES_WORKLOAD_EVIDENCE_REQUIRED'


@pytest.mark.parametrize('value,expected',[(0,True),(999,True),(1000,False),(True,False),(None,False)])
def test_shared_weight_predicate(value,expected):
    assert valid_forward_weight(value) is expected
