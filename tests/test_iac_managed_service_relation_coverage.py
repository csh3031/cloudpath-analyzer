"""HCL/Plan declaration parity: incomplete sibling paths and unresolved scope."""
import pytest
from backend.iac.managed_services import project_hcl_services, hcl_scope_restricted
from test_iac_managed_services import r, rel, plan, pm
from test_plan_adapter import row


@pytest.mark.parametrize('source', ['hcl','plan'])
@pytest.mark.parametrize('reverse', [False,True])
@pytest.mark.parametrize('shape', ['missing','invalid','complete','absent'])
def test_nested_relation_coverage(source, reverse, shape):
    ref = '${aws_lb_target_group.b.arn}' if source == 'hcl' else 'opaque-b'
    groups = [{'arn':ref}]
    if shape == 'missing': groups.append({})
    elif shape == 'invalid': groups.append({'arn':None})
    elif shape == 'complete': groups.append({'arn':ref})
    else: groups = [{},{}]
    if reverse: groups.reverse()
    attrs = {'default_action':[{'forward':[{'target_group':groups}]}]}
    m = (project_hcl_services([r('aws_lb_listener.a',**attrs),r('aws_lb_target_group.b')]) if source=='hcl'
         else pm(plan([row('aws_lb_listener','a',attrs),row('aws_lb_target_group','b',{'arn':ref})])))
    v = rel(m,'aws_lb_listener.a','default_action.*.forward.*.target_group.*.arn')
    assert v['targets'] == (['aws_lb_target_group.b'] if shape=='complete' else [])
    assert v['value_status'] == ({'hcl':'HCL_PRESENT_UNVERIFIED','plan':'PLANNED_VALUE'}[source] if shape=='complete' else 'NOT_PROVIDED' if shape=='absent' else 'UNRESOLVED_REFERENCE_OR_VALUE')
    assert m['complete'] is False and m['connectivity_status']=='NOT_EVALUATED'
    assert 'opaque-b' not in repr(m)


@pytest.mark.parametrize('override', [{'region':'us-test-1'}, {'network_configuration':[{'dynamic':{'subnets':{}}}]}])
@pytest.mark.parametrize('side', ['source','target'])
def test_nested_scope_prevents_exact_link(override,side):
    source=r('aws_ecs_service.a',cluster='${aws_ecs_cluster.b.arn}',launch_type='FARGATE')
    target=r('aws_ecs_cluster.b')
    (source if side=='source' else target).attributes.update(override)
    m=project_hcl_services([source,target])
    assert not rel(m,source.id,'cluster')['targets']
    assert m['connectivity_status']=='NOT_EVALUATED'
    if side=='source':
        assert next(x for x in m['resources'] if x['address']==source.id)['configuration']['launch_type']=={'status':'UNRESOLVED_DECLARATION_CONTEXT'}


def test_scope_budget(monkeypatch):
    import backend.iac.managed_services as ms
    monkeypatch.setattr(ms,'MAX_WORK',3)
    assert hcl_scope_restricted({'x':[1,2,3]})


def test_scope_plain_nested_allowed():
    assert not hcl_scope_restricted({'network_configuration':[{'subnets':['${aws_subnet.a.id}']}]})


@pytest.mark.parametrize('extra',[{'region':'us-test-1'}, {'network_configuration':[{'dynamic':{'subnets':{}}}]}])
def test_web_scope_same_guard(monkeypatch,extra):
    import backend.iac.managed_service_web as web
    monkeypatch.setattr(web,'_root_policy_sources',lambda _: ([{}],None))
    monkeypatch.setattr(web,'_default_provider_scope',lambda *_args,**_kw: True)
    monkeypatch.setattr(web,'resources_from_document',lambda _: [r('aws_ecs_service.a',**extra)])
    with pytest.raises(ValueError,match='Unsupported resource scope'):
        web._root_resources([('root.tf',b'')])
