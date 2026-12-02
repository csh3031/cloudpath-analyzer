"""Synthetic HCL/Plan relationship parity; no provider/runtime claim."""
import pytest
from backend.iac.managed_services import project_hcl_services
from test_iac_managed_services import r, rel, plan, pm
from test_plan_adapter import row


def project(source, data):
    if source == 'hcl':
        return project_hcl_services([r(a, **attrs) for a, attrs in data])
    return pm(plan([row(*a.split('.'), attrs) for a, attrs in data]))


@pytest.mark.parametrize('source', ['hcl', 'plan'])
@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('shape', ['nested_empty', 'terminal_empty', 'complete', 'all_empty'])
def test_empty_sibling_collection(source, reverse, shape):
    def ref(a, field):
        return '${' + a + '.' + field + '}' if source == 'hcl' else 'opaque-' + a
    if shape in ('nested_empty', 'complete', 'all_empty'):
        dst = 'aws_lb_target_group.b'
        groups = [{'arn': ref(dst, 'arn')}]
        blocks = [{'target_group': groups}, {'target_group': [] if shape == 'nested_empty' else groups}]
        if shape == 'all_empty': blocks = [{'target_group': []}, {'target_group': []}]
        if reverse: blocks.reverse()
        src = 'aws_lb_listener.a'
        path = 'default_action.*.forward.*.target_group.*.arn'
        attrs = {'default_action': [{'forward': blocks}]}
        dest = {'arn': ref(dst, 'arn')}
    else:
        dst = 'aws_subnet.b'; src = 'aws_ecs_service.a'
        path = 'network_configuration.*.subnets'
        blocks = [{'subnets': [ref(dst, 'id')]}, {'subnets': []}]
        if reverse: blocks.reverse()
        attrs = {'network_configuration': blocks}; dest = {'id': ref(dst, 'id')}
    result = project(source, [(src, attrs), (dst, dest)])
    link = rel(result, src, path)
    assert link['targets'] == ([dst] if shape == 'complete' else [])
    if shape in ('nested_empty', 'terminal_empty'):
        assert link['value_status'] == 'UNRESOLVED_REFERENCE_OR_VALUE'
    if shape == 'all_empty': assert link['value_status'] == 'NOT_PROVIDED'
    assert result['complete'] is False and result['runtime_state'] == 'NOT_OBSERVED'
    assert 'opaque-' not in repr(result)


# One representative relation from each original H2f.4 family, together in
# the same declaration context. A broken/masked relationship must not be
# promoted and must not erase unrelated, explicitly resolved candidates.
FAMILIES = [
    ('aws_lb_listener.a', 'load_balancer_arn', 'aws_lb.b', 'arn', 'ELBV2'),
    ('aws_ecs_service.a', 'cluster', 'aws_ecs_cluster.b', 'arn', 'ECS'),
    ('aws_eks_node_group.a', 'cluster_name', 'aws_eks_cluster.b', 'name', 'EKS'),
    ('aws_db_instance.a', 'db_subnet_group_name', 'aws_db_subnet_group.b', 'name', 'RDS'),
    ('aws_s3_bucket_policy.a', 'bucket', 'aws_s3_bucket.b', 'id', 'S3'),
    ('aws_vpc_endpoint.a', 'vpc_id', 'aws_vpc.b', 'id', 'VPC_ENDPOINT'),
]


@pytest.mark.parametrize('broken', [-1, 0, 1, 2, 3, 4, 5])
@pytest.mark.parametrize('source', ['hcl', 'plan'])
def test_six_family_combined_parity(source, broken):
    data = []
    for i, (a, field, b, identity, _) in enumerate(FAMILIES):
        value = '${'+b+'.'+identity+'}' if source == 'hcl' else 'opaque-'+str(i)
        data.extend([(a, {field: ('${var.unresolved}' if source == 'hcl' else 'opaque-unknown') if i == broken else value}), (b, {identity: value})])
    result = project(source, data)
    for i, (a, field, b, _, family) in enumerate(FAMILIES):
        assert rel(result, a, field)['targets'] == ([] if i == broken else [b])
        assert next(row for row in result['resources'] if row['address']==a)['family'] == family
    assert result['complete'] is False
    assert result['connectivity_status'] == 'NOT_EVALUATED'
    assert result['authorization_status'] == 'NOT_EVALUATED'
    assert result['runtime_state'] == 'NOT_OBSERVED'
    assert 'opaque-' not in repr(result)
