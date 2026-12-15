"""Corroborate provider expressions and data relations from submitted files."""
from base64 import b64encode
from copy import deepcopy
import json

import pytest

from backend.iac.declaration_comparison_web import compare_declaration_upload
from backend.iac.integrated_declaration_evidence import integrated_comparison
from backend.iac.plan_adapter import load_plan
from backend.iac.upload_snapshot import load_snapshot
from test_h2g_exit_ax import _fixture_hcl
from test_h2g_integrated_k import inputs
from test_h2g_session_projection import request_data
from test_module_session import zip_bytes


REGION = 'ap-northeast-2'


def inputs_with_region(*, source='var', override=False, alias=False, fault=None):
    hcl, plan, schema, *_ = inputs(alias=alias)
    ref = 'local.selected' if source == 'local' else 'var.analysis_region'
    hcl['provider'][0]['aws']['region'] = '${' + ref + '}'
    fields = plan['configuration']['provider_config']['aws']['expressions']
    fields['region'] = {'references': [ref]}
    plan['variables'] = {'analysis_region': {'value': REGION}}
    settings = {}
    variable = ['type = string']
    if not override:
        variable.append(f'default = "{REGION}"')
        settings['default'] = REGION
    if fault == 'sensitive':
        variable.append('sensitive = true')
        settings['sensitive'] = True
    plan['configuration']['root_module']['variables'] = {'analysis_region': settings}
    decl = '\nvariable "analysis_region" {\n' + '\n'.join(variable) + '\n}\n'
    if source == 'local':
        value = 'data.aws_subnet.private_data.id' if fault == 'external-expression' else 'var.analysis_region'
        decl += f'locals {{ selected = {value} }}\n'
    files = {'main.tf': _fixture_hcl(hcl) + decl}
    options = {'root': '.'}
    if override and fault != 'missing-override':
        files['selected.tfvars'] = f'analysis_region = "{REGION}"\n'
        options['tfvars'] = 'selected.tfvars'
    if fault == 'plan-variable':
        plan['variables']['analysis_region']['value'] = 'us-east-1'
    elif fault == 'different-reference':
        fields['region']['references'] = ['var.other']
    elif fault == 'unrelated-literal':
        fields['region'] = {'constant_value': REGION}
    elif fault == 'data-region':
        data = next(r for r in plan['planned_values']['root_module']['resources'] if r['mode'] == 'data')
        changed = next(r['change'] for r in plan['resource_changes'] if r['address'] == data['address'])
        data['values']['region'] = changed['after']['region'] = 'us-east-1'
    elif fault == 'unknown-data':
        change = next(r['change'] for r in plan['resource_changes'] if r['mode'] == 'data')
        change['after_unknown'] = {'id': True}
    return [zip_bytes(files)], plan, schema, options


@pytest.mark.parametrize('source,override,alias', [
    ('var', False, False), ('var', True, True), ('local', False, True), ('local', True, False),
])
def test_confirmed_region_replays_existing_data_and_session_gates(source, override, alias):
    files, plan, schema, options = inputs_with_region(source=source, override=override, alias=alias)
    raw = json.dumps(plan).encode()
    left, right = load_snapshot(files, **options), load_plan(raw)
    original = deepcopy((left, right, plan, schema, files))
    result = integrated_comparison(left, right, files, raw, schema, **options, session=request_data())
    evidence = result['supplied_hcl_data_projection']
    assert evidence['status'] == 'SUPPLIED_STATIC_RELATIONS_MATCH', evidence
    assert evidence['provider_region_input'] == 'CORROBORATED_DECLARED_INPUT'
    assert evidence['corroborated_data_instances'] == 1 and evidence['data_lookup'] == 'NOT_PERFORMED'
    assert evidence['direct_session']['status'] == 'SAME_STATIC_SCENARIO_RESULT'
    assert evidence['direct_session']['hcl']['prediction'] == evidence['direct_session']['plan']['prediction'] == 'REACHABLE'
    assert left[2]['analysis_restricted'] and right[2]['analysis_restricted']
    assert not evidence['session_admission_changed'] and not evidence['live_observation']
    assert (left, right, plan, schema, files) == original


@pytest.mark.parametrize('fault', ['sensitive', 'missing-override', 'plan-variable', 'different-reference',
                                  'unrelated-literal', 'data-region', 'unknown-data', 'external-expression'])
def test_unproven_region_or_data_keeps_comparison_restricted(fault, monkeypatch):
    monkeypatch.setenv('AWS_REGION', REGION)
    monkeypatch.setenv('TF_VAR_analysis_region', REGION)
    files, plan, schema, options = inputs_with_region(
        source='local' if fault == 'external-expression' else 'var', override=fault == 'missing-override', fault=fault)
    raw = json.dumps(plan).encode()
    left, right = load_snapshot(files, **options), load_plan(raw)
    result = integrated_comparison(left, right, files, raw, schema, **options, session=request_data())
    evidence = result['supplied_hcl_data_projection']
    assert evidence['status'] == 'RESTRICTED'
    assert 'direct_session' not in evidence and 'provider_region_input' not in evidence
    assert REGION not in repr(evidence) and 'us-east-1' not in repr(evidence)


def test_declaration_upload_reuses_corroboration_without_registering_inventory():
    files, plan, schema, options = inputs_with_region(override=True, alias=True)
    uploads = {key: {'name': name, 'content_base64': b64encode(json.dumps(value).encode()).decode()}
               for key, name, value in (('plan_file', 'plan.json', plan), ('schema_file', 'schema.json', schema))}
    body = {'hcl_files': files, 'input_identity': 'fixture', **uploads, **options}
    frozen = deepcopy(body)
    response = compare_declaration_upload(body, 'fixture')
    evidence = response['comparison']['supplied_hcl_data_projection']
    assert evidence['status'] == 'SUPPLIED_STATIC_RELATIONS_MATCH', evidence
    assert evidence['provider_region_input'] == 'CORROBORATED_DECLARED_INPUT'
    assert response['inventory_registration'] == 'NOT_PERFORMED' and not response['session_admission_changed']
    assert body == frozen
