"""Verify the independent synthetic export through the normal Workspace path."""

from hashlib import sha256
import json
import subprocess
from time import monotonic, sleep

import pytest

from backend.iac.path_workspace import analyze_workspace
from scripts import collector_mock_preflight as preflight
from scripts.serve_cloudpath import load_web_app
from test_h3_h4_rc15_workspace_jobs import local_app
from test_h3_h4_workspace import HCL, file_entry, input_body
from test_h3_h4_workspace_input_lifecycle import HARNESS, SCRIPT


@pytest.fixture(scope='module')
def archive(tmp_path_factory):
    root = tmp_path_factory.mktemp('collector-export').resolve()
    root.chmod(0o700)
    run = preflight.run(root)
    preflight.export(root, run['local_confirmation'])
    assert preflight.verify(root)['status'] == 'SYNTHETIC_AUDIT_CONSISTENT_ONLY'
    return (root / preflight.ARCHIVE_NAME).read_bytes()


def audit_files(raw, name='collector-mock-audit.zip'):
    return {'audit_archive': file_entry(name, raw)}


def test_worker_returns_fingerprint_only_from_independent_export(archive):
    with local_app() as (post, source):
        body = dict(input_identity=source['input_identity'], mode='collector_mock_audit', params={},
                    files=audit_files(archive, 'audit-copy.zip'))
        status, job = post('start', body)
        assert status == 202
        deadline = monotonic() + 8
        while monotonic() < deadline:
            status, response = post('status', job)
            if status != 202:
                break
            sleep(.02)
        assert status == 200 and response['state'] == 'completed'
    result = response['result']
    digest = sha256(archive).hexdigest()
    assert result['view'] is result['component_evidence'] is None
    assert result['result'] == dict(
        status='SYNTHETIC_AUDIT_CONSISTENT_ONLY', archive_sha256=digest,
        authenticated_sender=False, ledger_verified_at_receiver=False, actual_dispatch=False,
        live_admission='DENIED', product_gate='OPEN', security_measurements='NOT_PERFORMED')
    assert result['scenario']['evidence_sha256'] == {'audit_archive': digest}
    assert 'content_base64' not in json.dumps(result)
    assert 'audit-copy.zip' not in json.dumps(result)


def test_replay_requires_same_audit_bytes(archive):
    app = load_web_app([file_entry(HCL.name, HCL.read_bytes())])
    body = input_body(app, 'collector_mock_audit', {}, audit_files(archive))
    first = analyze_workspace(app, body)
    replay = {**body, 'replay_evidence': first['scenario']['evidence_sha256']}
    assert analyze_workspace(app, replay) == first
    with pytest.raises(ValueError, match='재현 시나리오'):
        analyze_workspace(app, {**replay, 'files': audit_files(archive[:-1])})


@pytest.mark.parametrize('case, message', [
    ('tampered', '모의 감사 ZIP의 지문'),
    ('wrong_extension', 'ZIP filename'),
    ('path', 'Unsafe ZIP'),
    ('oversized', 'byte limit'),
    ('unexpected_role', '파일의 역할'),
])
def test_rejects_nonmatching_or_invalid_evidence(archive, case, message):
    app = load_web_app([file_entry(HCL.name, HCL.read_bytes())])
    files = {
        'tampered': audit_files(archive + b'x'),
        'wrong_extension': audit_files(archive, 'audit.json'),
        'path': audit_files(archive, '../audit.zip'),
        'oversized': audit_files(b'a' * (512 * 1024 + 1)),
        'unexpected_role': {'inventory': file_entry('audit.zip', archive)},
    }[case]
    with pytest.raises(ValueError, match=message):
        analyze_workspace(app, input_body(app, 'collector_mock_audit', {}, files))


def test_browser_renders_audit_result_without_connectivity_claim(archive):
    app = load_web_app([file_entry(HCL.name, HCL.read_bytes())])
    result = analyze_workspace(app, input_body(app, 'collector_mock_audit', {}, audit_files(archive)))
    command = f"""
setImmediate(() => {{
  const mode='collector_mock_audit';
  context.modes[mode]={{params:[],required_files:['audit_archive'],optional_files:[]}};
  get('mode').value=mode;
  populateParams();
  showResult({json.dumps(result)});
  const input=get('files').children[0].children[0];
  console.log(JSON.stringify({{
    accept: input.accept, required: input.required,
    lines: get('result').children.map(row=>row.textContent),
    raw: JSON.parse(get('raw').textContent), saved: exported
  }}));
}});
"""
    execution = subprocess.run(['node', '-e', HARNESS + SCRIPT + command], check=True,
                               capture_output=True, timeout=10, text=True)
    observed = json.loads(execution.stdout)
    assert observed['accept'] == '.zip' and observed['required']
    assert observed['lines'][0] == '고정 모의 감사 ZIP 지문 일치'
    assert observed['lines'][1] == sha256(archive).hexdigest()
    assert '보안 실측은 미수행' in observed['lines'][2]
    assert observed['raw'] == result['result'] and observed['saved'] == result['scenario']
