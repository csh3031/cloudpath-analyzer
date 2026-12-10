from copy import deepcopy

import pytest

from scripts.phase8_mixed_load import ROOT, SCHEMA, measure, validate_report


@pytest.fixture(scope='module')
def measured():
    sample = (ROOT / 'samples/terraform/session_demo.tf').read_bytes()
    report = dict(schema=SCHEMA, scope='LINUX_DEVELOPMENT', outcome='MEASURED',
                  target='NOT_APPROVED', cycles=[])
    measure(report, sample)
    return report, sample


def test_repeated_loopback_workload(measured):
    report, sample = measured
    assert validate_report(report, sample, 'LINUX_DEVELOPMENT') == report


@pytest.mark.parametrize(('index', 'field', 'invalid'), [
    (0, 'before', 'wrong'),
    (0, 'workspace_busy_http', 202),
    (1, 'old_workspace_status_http', 200),
    (2, 'prior_workspace_sha256', '0' * 64),
    (3, 'total_ms', float('nan')),
], ids=['input-binding', 'duplicate-work', 'old-job-removal', 'cancel-preserves-analysis', 'finite-time'])
def test_invalid_mixed_load_evidence(measured, index, field, invalid):
    report, sample = measured
    altered = deepcopy(report)
    altered['cycles'][index][field] = invalid
    with pytest.raises(ValueError):
        validate_report(altered, sample, 'LINUX_DEVELOPMENT')
