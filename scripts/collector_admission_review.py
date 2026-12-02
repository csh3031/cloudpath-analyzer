"""Offline admission review; historical evidence is never a live authorization.

No adapter, credentials, filesystem, subprocess, network or runtime dispatch.
The supplied plan, receipt, identity, clock and counters are hypothetical.
The pinned historical report hashes identify local bytes, not authenticity.
"""
from scripts import collector_counter_evidence as counter
from scripts import collector_syscall_evidence as syscall
from scripts.collector_plan import PlanError, check_mock_candidate

_COUNTER_REPORT = 'c4216ffbddaf4fe2e702ea580a2760b8ea0e3d604976cbd61b16cca7fc067d8c'
_SYSCALL_REPORT = 'e1c09224053b886200d932ada3ba057f81991bb1bd0825bf79f0bf592698463e'
_OPEN = ('CURRENT_RUNTIME_CONFINEMENT', 'LIVE_IDENTITY_AND_LEAST_PRIVILEGE',
         'LIVE_EGRESS_ENFORCEMENT', 'DURABLE_APPROVAL_AND_REVOCATION',
         'CREDENTIAL_AND_DATA_LIFECYCLE', 'FINAL_SEC_S8_SEC_UV',
         'H2F4_EXIT_AND_RELEASE_GATES')


def _historical(data, expected, validator, status):
    if type(data) is not bytes or not 0 < len(data) <= counter.MAX_BYTES:
        return 'NOT_VERIFIED'
    if counter.sha(data) != expected:
        return 'NOT_VERIFIED'
    try:
        result = validator(data)
    except counter.EvidenceError:
        return 'NOT_VERIFIED'
    if (result.get('status') != status or result.get('product_gate') != 'OPEN'
            or result.get('report_sha256') != expected):
        return 'NOT_VERIFIED'
    return 'HISTORICAL_CONSISTENT_ONLY'


def review(plan, receipt, identity, now, *, cancelled, attempts_used, operation,
           counter_report, syscall_report):
    """Return fixed aggregate review codes, never a dispatch token.

    Reject invalid synthetic plans without processing supplied reports. Even a
    valid mock candidate and both historical reports cannot close any live gate.
    No report or caller input can override the fixed open requirements.
    """
    result = {'schema': 'cloudpath-collector-admission-review-v1',
              'status': 'REVIEW_BLOCKED', 'candidate': 'NOT_VERIFIED',
              'counter': 'NOT_VERIFIED', 'syscall': 'NOT_VERIFIED',
              'reason': 'MOCK_CANDIDATE_REJECTED', 'actual_dispatch': False,
              'live_admission': 'DENIED', 'product_gate': 'OPEN',
              'open_requirements': list(_OPEN)}
    try:
        check_mock_candidate(plan, receipt, identity, now, cancelled=cancelled,
                             attempts_used=attempts_used, operation=operation)
    except PlanError:
        return result
    result['candidate'] = 'MOCK_CANDIDATE_ONLY'
    result['counter'] = _historical(counter_report, _COUNTER_REPORT, counter.validate_report,
                                    'HISTORICAL_COUNTER_EVIDENCE_CONSISTENT')
    result['syscall'] = _historical(syscall_report, _SYSCALL_REPORT, syscall.validate_report,
                                    'HISTORICAL_SYSCALL_EVIDENCE_CONSISTENT')
    if result['counter'] == result['syscall'] == 'HISTORICAL_CONSISTENT_ONLY':
        result.update(status='MOCK_REVIEW_COMPLETE', reason='LIVE_REQUIREMENTS_OPEN')
    else:
        result['reason'] = 'HISTORICAL_EVIDENCE_NOT_VERIFIED'
    return result
