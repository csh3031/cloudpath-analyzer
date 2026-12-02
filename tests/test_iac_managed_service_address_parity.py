"""Candidate-only scope checks; no Terraform execution or runtime inference."""
import pytest
from backend.iac.managed_services import project_hcl_services
from test_iac_managed_services import r, rel, plan, pm
from test_plan_adapter import row


def by_address(model, address):
    return next(x for x in model['resources'] if x['address'] == address)


@pytest.mark.parametrize('reverse', [False, True])
def test_duplicate_source_never_selected(reverse):
    rows = [r('aws_lb.a', load_balancer_type='application', subnets=['${aws_subnet.b.id}']),
            r('aws_lb.a', load_balancer_type='network'), r('aws_subnet.b')]
    model = project_hcl_services(rows[::-1] if reverse else rows)
    lb = by_address(model, 'aws_lb.a')
    assert lb['configuration']['load_balancer_type'] == {'status':'UNRESOLVED_DECLARATION_CONTEXT'}
    assert not rel(model, 'aws_lb.a', 'subnets')['targets']
    assert all(x == 'UNRESOLVED_DECLARATION_CONTEXT' for x in lb['field_status'].values())


@pytest.mark.parametrize('reverse', [False, True])
def test_duplicate_target_never_selected(reverse):
    rows = [r('aws_lb_listener.a', load_balancer_arn='${aws_lb.b.arn}'),
            r('aws_lb.b', load_balancer_type='application'), r('aws_lb.b', load_balancer_type='network')]
    m = project_hcl_services(rows[::-1] if reverse else rows)
    assert not rel(m, 'aws_lb_listener.a', 'load_balancer_arn')['targets']
    assert by_address(m, 'aws_lb.b')['configuration']['load_balancer_type'] == {'status':'UNRESOLVED_DECLARATION_CONTEXT'}


def test_duplicate_filtered_provider_not_silently_selected():
    other = r('aws_lb.b', load_balancer_type='network')
    other.provider = 'other'
    rows = [r('aws_lb_listener.a', load_balancer_arn='${aws_lb.b.arn}'), r('aws_lb.b'), other]
    assert not rel(project_hcl_services(rows), 'aws_lb_listener.a', 'load_balancer_arn')['targets']


@pytest.mark.parametrize('scope', ['module.app.', 'module.app[0].', 'module.app["blue"].module.inner.'])
def test_explicit_hcl_module_and_index_candidate(scope):
    src = scope + 'aws_lb_listener.a[0]'
    dst = scope + 'aws_lb.b["blue"]'
    rows = [r(src, load_balancer_arn='${'+dst+'.arn}'), r(dst), r(scope+'aws_lb.b["green"]')]
    m = project_hcl_services(rows)
    assert rel(m, src, 'load_balancer_arn')['targets'] == [dst]
    assert m['connectivity_status'] == 'NOT_EVALUATED'


def test_unindexed_hcl_reference_not_guessed():
    src='module.app.aws_lb_listener.a'
    m=project_hcl_services([r(src,load_balancer_arn='${module.app.aws_lb.b.arn}'),r('module.app.aws_lb.b[0]')])
    assert not rel(m,src,'load_balancer_arn')['targets']


@pytest.mark.parametrize('mode', ['unique','ambiguous','masked'])
def test_plan_indexed_module_identity(mode):
    scope='module.app[0].'
    src=row('aws_lb_listener','a',{'load_balancer_arn':'opaque-test-arn'},scope)
    src['address']+='[0]'
    dst=row('aws_lb','b',{'arn':'opaque-test-arn'},scope); dst['address']+='["blue"]'
    second=row('aws_lb','b',{'arn':'opaque-test-arn' if mode=='ambiguous' else 'other-test-arn'},scope); second['address']+='["green"]'
    d=plan([src,dst,second]); d['planned_values']['root_module']={'child_modules':[{'address':scope[:-1],'resources':[src,dst,second]}]}
    if mode=='masked': d['resource_changes'][1]['change']['after_sensitive']={'arn':True}
    m=pm(d)
    assert rel(m,src['address'],'load_balancer_arn')['targets']==([dst['address']] if mode=='unique' else [])
    assert 'opaque-test-arn' not in repr(m)
