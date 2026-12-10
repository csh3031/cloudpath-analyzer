"""Terraform ZIP egress through the same app and common policy/routing engines."""
import base64
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import pytest

from scripts.serve_cloudpath import load_web_app, run_analysis

FIXTURES = Path(__file__).parent
ENDPOINT = '/api/iac-egress'


def load_project(name='project-egress.zip', *, edits=(), extra=None):
    raw = (FIXTURES / ('phase8_rc63_' + name)).read_bytes()
    if edits or extra:
        output = BytesIO()
        with ZipFile(BytesIO(raw)) as source, ZipFile(output, 'w') as target:
            for path in source.namelist():
                text = source.read(path).decode()
                for old, new in edits:
                    text = text.replace(old, new)
                target.writestr(path, text)
            if extra:
                target.writestr(*extra)
        raw = output.getvalue()
    return load_web_app([dict(name=name, content_base64=base64.b64encode(raw).decode())], root='.')


def payload(app, **overrides):
    source = next(i for i, ep in enumerate(app.endpoints) if ep['ip'] == '10.0.1.10')
    return dict(dict(source=source, destination_ip='8.8.8.8', protocol='tcp',
                     source_port=49152, destination_port=443, input_identity=app.identity,
                     complete_config=True, complete_nacl_config=True, complete_routing_config=True,
                     assume_tracked_response=True, assume_unmodified_default_nacl=False), **overrides)


def test_same_local_module_zip_internal_and_direct_egress():
    app = load_project()
    assert app.snapshot['iac_egress_available'] is True
    body = payload(app)
    common = {k:v for k,v in body.items() if k != 'destination_ip'}
    dest = next(i for i, ep in enumerate(app.endpoints) if ep['ip']=='10.0.2.20')
    internal = app.analyze(dict(common, destination=dest, assume_direct_private=True))
    result = run_analysis(app, body, path=ENDPOINT)
    assert internal['predicted_connectivity'] == 'REACHABLE'
    assert internal['input_identity'] == result['input_identity'] == result['route']['input_identity']
    assert result['source_kind'] == 'TERRAFORM_DECLARED'
    assert result['live_observation'] is False
    assert result['request_status'] == 'CONDITIONAL_CANDIDATE'
    assert result['session_status'] == result['internet_reachability'] == 'UNKNOWN'
    assert result['route']['hops'][-1]['resource_id'] == 'module.network.aws_internet_gateway.egress'
    assert result['response'][-2]['stage'] == 'SOURCE_NACL_INGRESS'
    assert result['response'][-2]['status'] == 'ALLOW_CANDIDATE'


@pytest.mark.parametrize('overrides,stage,status', [
    ({'destination_port': 5432}, 'SOURCE_SG_EGRESS', 'BLOCKED'),
    ({'complete_nacl_config': False}, 'SOURCE_NACL_EGRESS', 'UNKNOWN'),
    ({'complete_routing_config': False}, 'EGRESS_ROUTE_SCOPE', 'UNKNOWN'),
    ({'destination_ip': '10.0.2.20'}, 'EGRESS_SCOPE', 'UNKNOWN'),
    ({'destination_ip': '224.0.0.1'}, 'EGRESS_SCOPE', 'UNKNOWN'),
])
def test_independent_followups_after_first_stop(overrides, stage, status):
    app = load_project()
    result = app.analyze_iac_egress(payload(app, **overrides))
    assert result['first_request_stop'] == stage and result['request_status'] == status
    stages = [row['stage'] for row in result['request']]
    assert all(row['evaluation_mode'] == 'INDEPENDENT_CHECK'
               for row in result['request'][stages.index(stage)+1:])


def test_public_nat_route_preserves_unresolved_return_mapping():
    app = load_project('project-nat-egress.zip')
    result = app.analyze_iac_egress(payload(app))
    assert result['request_status'] == 'CONDITIONAL_CANDIDATE'
    assert [h['stage'] for h in result['route']['hops']] == [
        'SOURCE_ENDPOINT','ROUTE_LOOKUP','PUBLIC_NAT_GATEWAY','ROUTE_LOOKUP','INTERNET_GATEWAY']
    assert result['route']['translation']['translated_source_port'] is None
    assert result['conditional_first_response_stop'] == 'NAT_SUBNET_INGRESS_PORT_RANGE'
    assert result['session_status'] == 'UNKNOWN'


def test_missing_public_ip_declaration_is_unknown():
    app = load_project(edits=(('associate_public_ip_address = true', 'associate_public_ip_address = false'),))
    result = app.analyze_iac_egress(payload(app))
    assert result['first_request_stop'] == 'ADDRESS_MAPPING'
    assert result['session_status'] == 'UNKNOWN'
    assert result['route']['translation']['translated_public_ip'] is None


def test_acl_return_rejection_does_not_assert_internet_session():
    app = load_project(edits=(('from_port = 49152\n    to_port = 49152\n  }\n  egress', 'from_port = 60000\n    to_port = 60000\n  }\n  egress'),))
    result = app.analyze_iac_egress(payload(app))
    assert result['request_status'] == 'CONDITIONAL_CANDIDATE'
    assert result['conditional_first_response_stop'] == 'SOURCE_NACL_INGRESS'
    assert result['response'][-2]['status'] == 'BLOCKED' and result['session_status'] == 'UNKNOWN'


@pytest.mark.parametrize('invalid', [
    {'input_identity': 'stale'}, {'protocol': 'udp'}, {'source': True}, {'destination_ip': '08.8.8.8'},
])
def test_wrong_context_or_scenario_rejected(invalid):
    app = load_project()
    with pytest.raises(ValueError):
        app.analyze_iac_egress(payload(app, **invalid))


def test_restricted_project_cannot_run_egress():
    app = load_project(extra=('terraform.auto.tfvars','unexpected = true'))
    assert app.snapshot['analysis_restricted']
    assert not app.snapshot.get('iac_egress_available')
    with pytest.raises(ValueError):
        app.analyze_iac_egress(payload(app))
