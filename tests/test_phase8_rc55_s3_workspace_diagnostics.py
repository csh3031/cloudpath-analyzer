"""Exercise S3 Workspace explanations over the existing synthetic S3 evidence."""
from pathlib import Path

import pytest

from backend.aws.s3_web import analyze_s3_upload
from backend.iac.path_workspace import analyze_workspace
from scripts.serve_cloudpath import load_web_app
from test_aws_s3_unified_evidence import args, raw
from test_aws_s3_web import body
from test_h3_h4_workspace import file_entry


@pytest.mark.parametrize(('case', 'integrated', 'network', 'bucket'), [
    ('bound', 'CONDITIONAL_ACCESS_CANDIDATE', 'CONDITIONAL_CANDIDATE', 'NO_MATCHING_ALLOW'),
    ('missing', 'UNKNOWN', 'CONDITIONAL_CANDIDATE', 'NO_MATCHING_ALLOW'),
    ('deny', 'UNKNOWN', 'NOT_EVALUATED', 'EXPLICIT_DENY'),
])
def test_s3_workspace_separates_path_policy_and_evidence(case, integrated, network, bucket):
    hcl = Path('samples/terraform/session_demo.tf')
    analyzer = load_web_app([file_entry(hcl.name, hcl.read_bytes())])
    evidence = {'authorization': raw('s3_authz_bucket_deny')} if case == 'deny' else args()
    if case == 'missing':
        evidence['manifest'] = None
    request = {**body(evidence), 'input_identity': analyzer.identity}
    canonical = analyze_s3_upload(request, analyzer.identity)
    params = request['params'].copy()
    mode = 's3_' + params.pop('source_kind', 'policy')
    answer = analyze_workspace(analyzer, {**request, 'mode': mode, 'params': params})
    assert answer['result'] == canonical['result']
    assert answer['result']['api_status'] == 'UNKNOWN'
    assert not answer['result']['live_observation']
    view = answer['view']
    diagnostic = view['s3_diagnostics']
    assert all(value == canonical['diagnostics_ko'][key] for key, value in diagnostic.items())
    assert diagnostic['integrated']['code'] == integrated
    assert view['connectivity_status'] == network and view['authorization_status'] == 'UNKNOWN'
    assert next(row for row in diagnostic['independent_findings'] if row['layer'] == 'bucket')['status']['code'] == bucket
    assert (diagnostic['evidence_reason']['code'] == 'UNIFIED_MANIFEST_MISSING') == (case != 'bound')
