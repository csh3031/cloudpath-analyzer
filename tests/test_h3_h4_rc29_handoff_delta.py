"""Verify that the handoff binds the bytes of the modern integration payload."""
import json

import pytest

from scripts.phase8_handoff_preflight import HandoffError, prepare_handoff
from test_h3_h4_phase8_handoff_preflight import digest, encoded, evidence, packed


@pytest.mark.parametrize('case', ['matches', 'missing_payload', 'other_bytes', 'extra_payload', 'wrong_report'])
def test_integration_handoff_binds_payload_delta(evidence, tmp_path, case):
    root, package, report = evidence
    summary = json.loads(report['summary.json'])
    summary.update(status='APPLY_AND_H3_H4_INTEGRATION_RC29_PASS',
                   changed_files=['project_manifest.json'] if case != 'wrong_report' else [])
    report['summary.json'] = encoded(summary)
    if case != 'missing_payload':
        package['payload/project_manifest.json'] = ((root/'project_manifest.json').read_bytes()
                                                    if case != 'other_bytes' else b'{}')
    if case == 'extra_payload':
        package['payload/extra.md'] = b'extra'
    payload_path, payload_hash = packed(tmp_path/'apply.zip', package)
    report_path, report_hash = packed(tmp_path/'report.zip', report)
    if case == 'matches':
        verified = prepare_handoff(root, payload_path, payload_hash, report_path, report_hash)
        assert verified['local_status'] == 'SOURCE_AND_ARTIFACTS_MATCH'
        assert verified['target_manifest_sha256'] == digest(package['target.json'])
        assert verified['phase8_admission'] == 'PENDING'
    else:
        with pytest.raises(HandoffError, match='변경 파일 목록' if case == 'wrong_report' else 'payload'):
            prepare_handoff(root, payload_path, payload_hash, report_path, report_hash)
