"""Matching source/engine, workspace evidence and input-bound egress replay."""
from urllib.parse import urlencode

import pytest

from backend.iac.path_workspace import PRESET_SCHEMA, analyze_workspace, workspace_context
from test_h3_h4_rc33_topology_workspace import workspace_script
from test_phase8_rc63_terraform_egress import load_project, payload


def body(app, **changes):
    params = payload(app, **changes)
    identity = params.pop('input_identity')
    return dict(input_identity=identity, mode='iac_egress', params=params, files={})


@pytest.mark.parametrize('fixture, changes, stop, verdict', [
    ('project-egress.zip', {}, None, 'CONDITIONAL_CANDIDATE'),
    ('project-egress.zip', {'destination_port': 5432}, 'SOURCE_SG_EGRESS', 'BLOCKED'),
    ('project-egress.zip', {'complete_nacl_config': False}, 'SOURCE_NACL_EGRESS', 'UNKNOWN'),
    ('project-nat-egress.zip', {}, None, 'CONDITIONAL_CANDIDATE'),
])
def test_workspace_reuses_packet_trace_and_round_trips(fixture, changes, stop, verdict):
    app = load_project(fixture)
    request = body(app, **changes)
    baseline = app.analyze_iac_egress(payload(app, **changes))
    result = analyze_workspace(app, request)
    assert result['result'] == baseline
    assert result['view']['request']['status'] == verdict
    assert result['view']['request']['first_stop'] == stop
    assert result['evidence_source_label'] == 'Terraform 선언'
    assert result['view']['live_observation'] is False and result['view']['response_conditional'] is True
    for direction in ('request','response'):
        checks = result['view'][direction]['checks']
        raw = baseline[direction]
        assert [(row['stage'],row['resource_ids'],row['evaluation_mode']) for row in checks] == [
            (row['stage'],row['web_resource_ids'],row['evaluation_mode']) for row in raw]
    if fixture == 'project-nat-egress.zip':
        assert result['view']['response']['first_stop'] == 'NAT_SUBNET_INGRESS_PORT_RANGE'
    preset = result['scenario']
    assert preset == dict(schema=PRESET_SCHEMA, input_identity=app.identity,
                          mode='iac_egress', params=request['params'], reenter=[], evidence_sha256={})
    assert analyze_workspace(app, dict(request, replay_evidence=preset['evidence_sha256'])) == result


def test_replay_rejects_swapped_input_and_unexpected_files():
    app = load_project()
    other = load_project('project-nat-egress.zip')
    request = body(app)
    with pytest.raises(ValueError, match='입력이 교체'):
        analyze_workspace(other, request)
    with pytest.raises(ValueError, match='역할'):
        analyze_workspace(app, dict(request, files={'nat_return': {}}))
    with pytest.raises(ValueError, match='증거 파일의 지문'):
        analyze_workspace(app, dict(request, replay_evidence={'different': '0'*64}))


def test_unqualified_snapshot_keeps_egress_mode_unavailable():
    app = load_project(extra=('terraform.auto.tfvars', 'unexpected = true'))
    assert 'iac_egress' not in workspace_context(app)['modes']
    with pytest.raises(ValueError, match='현재 입력에서'):
        analyze_workspace(app, body(app))


@pytest.mark.parametrize('hash_kind, selected', [('bound', 'iac_egress'), ('stale', 'iac_direct'), ('duplicate', 'iac_direct')])
def test_link_selects_egress_only_on_matching_current_input(hash_kind, selected):
    app = load_project()
    ctx = workspace_context(app)
    fragment = '#' + urlencode(dict(input=app.identity if hash_kind != 'stale' else 'old', mode='iac_egress'))
    if hash_kind == 'duplicate':
        fragment += '&mode=iac_egress'
    actual = workspace_script(ctx, fragment, '''
console.log(JSON.stringify({posts,mode:get('mode').value,status:get('context-status').textContent,
  fields:get('params').children.map(row=>row.children[0].name)}));
''')
    assert actual['mode'] == selected and actual['posts'] == 0
    assert ('destination_ip' in actual['fields']) == (hash_kind == 'bound')
