"""Bounded automatic pairing for explicitly selected local IAM instances."""
import pytest
from test_iac_iam_module_pairing_web import run, synthetic, PREFIX, P
from test_iac_iam_module_policy import fixture
from test_iac_iam_repeated_resources import project, attrs, I, A, T
from test_iac_iam_module_inputs import project as input_project


@pytest.mark.parametrize('suffix', ['[0]', '[1]', '["blue"]', '["green"]'])
def test_instance_pairs(synthetic, suffix):
    d = project(each=suffix.startswith('["'))
    out = run(d, PREFIX+P+suffix)
    assert out['status'] == 'DIRECT_LINK_CANDIDATES'
    assert out['selections'] == [
        {'policy': PREFIX+A+suffix, 'attachment': PREFIX+T+suffix},
        {'policy': PREFIX+I+suffix, 'attachment': None}]


@pytest.mark.parametrize('suffix', ['', '[2]', '["blue"]'])
def test_invalid_instance(synthetic, suffix):
    assert run(project(), PREFIX+P+suffix)['selections'] == []


def test_module_and_resource(synthetic):
    d = project()
    d['main.tf']['module'][0]['iam']['count'] = 2
    prefix = 'module.iam[1].'
    out = run(d, prefix+P+'[0]')
    assert len(out['selections']) == 2
    assert all(s['policy'].startswith(prefix) for s in out['selections'])


def test_module_input(synthetic):
    assert len(run(input_project())['selections']) == 2


@pytest.mark.parametrize('value', ['${var.missing}', '${file("/tmp/not-read")}', 123])
def test_unresolved_input(synthetic, value):
    d = input_project()
    d['main.tf']['module'][0]['iam']['effect'] = value
    assert run(d)['selections'] == []


def test_sensitive_input(synthetic):
    d = input_project()
    d['iam/main.tf']['variable'][0]['effect']['sensitive'] = True
    assert run(d)['selections'] == []


def test_nested_input(synthetic):
    d = input_project()
    d['main.tf']['module'] = [{'wrap': {'source':'./wrap', 'effect':'"Deny"'}}]
    d['wrap/main.tf'] = {'variable':[{'effect':{'type':'${string}'}}],
                        'module':[{'iam':{'source':'../iam','effect':'${var.effect}'}}]}
    assert len(run(d,'module.wrap.module.iam.'+P)['selections']) == 2


def test_wrong_principal_index(synthetic):
    d = project()
    attrs(d,I)['role'] = '${aws_iam_role.p[1].name}'
    out = run(d,PREFIX+P+'[0]')
    assert out['selections'] == [{'policy':PREFIX+A+'[0]','attachment':PREFIX+T+'[0]'}]


def test_missing_policy_index(synthetic):
    d = project()
    attrs(d,T)['policy_arn'] = '${aws_iam_policy.selected[9].arn}'
    out = run(d,PREFIX+P+'[0]')
    assert out['selections'] == [{'policy':PREFIX+I+'[0]','attachment':None}]


@pytest.mark.parametrize('count', [-1, 129, '${var.missing}', True])
def test_unresolved_expansion(synthetic, count):
    d = project()
    attrs(d,I)['count'] = count
    assert run(d,PREFIX+P+'[0]')['selections'] == []


def test_duplicate_policy_attachment(synthetic):
    d = project()
    attrs(d,T)['role'] = '${aws_iam_role.p[0].name}'
    attrs(d,T)['policy_arn'] = '${aws_iam_policy.selected[0].arn}'
    out = run(d,PREFIX+P+'[0]')
    assert out['status'] == 'MANUAL_SELECTION_REQUIRED' and out['selections'] == []


def test_real_parser():
    d = {'main.tf': 'module "iam" {\n source = "./iam"\n count = 2\n}',
         'iam/main.tf': 'resource "aws_iam_role" "p" { count = 2 }\nresource "aws_iam_role_policy" "i" {\n count = 2\n role = aws_iam_role.p[count.index].name\n policy = "{}"\n}'}
    prefix = 'module.iam[1].'
    assert run(d,prefix+P+'[0]')['selections'] == [
        {'policy':prefix+'aws_iam_role_policy.i[0]', 'attachment':None}]
