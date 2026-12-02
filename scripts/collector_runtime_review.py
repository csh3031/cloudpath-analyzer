"""Fixed offline readiness review, not a live launcher or sandbox.

A successful historical review permits only a fresh fixed synthetic QA trial.
The trial does not execute the requested plan. No credential or AWS adapter.
Trusted local source, interpreter and OS are prerequisites.
"""
import hashlib
from pathlib import Path
from scripts import collector_admission_review as admission
from scripts import collector_combined_boundary_probe as boundary

_SOURCE = {
    'collector_combined_boundary_probe.py': 'ad4443f4c62603ef7ef417679580a8199bca6471208833e614737ed8184e092e',
    'collector_combined_boundary_worker.py': '28d6b2916ab1f63b244e106910b028dba9bed81e8b7a4089c6c472f839c14434',
    'collector_file_boundary_probe.py': 'd56f41d9fe57256690349a30a01882f307719ac9af8e089a532fcd09fb04d51a',
    'collector_mock_process.py': '221f6e15e13447767dee912c2d45b27a2ca1f6eaf1b6821149e326b35ce50dc9',
    'collector_mock_process_worker.py': 'a2476624093485fb3401e87b0ccdcbb129fcc9f8f7293afe5b496c2d5541e6d4',
    'collector_namespace_probe.py': 'c684cab97c78b31f65a477b00f060b914885785825296d3ea90a9baa1df036e4',
}
# Compare canonical, typed aggregate data; bool must not equal integer 1.
def _exact(value, expected):
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return set(value) == set(expected) and all(_exact(value[k], v) for k, v in expected.items())
    return value == expected


def _sources_match():
    root = Path(__file__).resolve().parent
    try:
        return all(hashlib.sha256((root / name).read_bytes()).hexdigest() == digest
                   for name, digest in _SOURCE.items())
    except OSError:
        return False


def _group(isolated, abi):
    net = dict(namespace_separate=isolated, same_host_uid=True, observations=2,
               only_loopback=True if isolated else None,
               zero_interface_counters=True if isolated else None)
    net.update({f'{direction}_packets_{when}': 0 if isolated else None
                for direction in ('rx','tx') for when in ('before','after')})
    checks = dict(allowed_read='OK', allowed_write='OK',
                  outside_read='DENIED' if isolated else 'OK',
                  outside_write='DENIED' if isolated else 'OK')
    return dict(network=net, landlock_abi=abi, file_checks=checks,
                parent_write_effects_verified=True, mock_audit_verified=True)


def _valid_probe(report):
    if type(report) is not dict or type(report.get('restricted')) is not dict:
        return False
    abi = report['restricted'].get('landlock_abi')
    if type(abi) is not int or abi < 3:
        return False
    expected = dict(schema='cloudpath-combined-boundary-v1',status='COMBINED_BOUNDARY_PROBE_PASS',
                    reason=None, control=_group(False,None), restricted=_group(True,abi),
                    actual_aws=False, release_approval='PENDING', scope='SAME_PROCESS_SYNTHETIC_ONLY',
                    syscall_observation='NOT_PERFORMED',packet_positive_control='NOT_PERFORMED',
                    source_sha256=dict(_SOURCE))
    return _exact(report, expected)


def review_current(plan, receipt, identity, now, *, cancelled, attempts_used, operation,
                   counter_report, syscall_report):
    """Review a hypothetical plan, then run only the pre-existing fixed QA trial.

    Never accepts external command, adapter, report of current trial, or override.
    Does not consume approval or execute the plan; no live admission on any path.
    """
    out = dict(schema='cloudpath-collector-runtime-review-v1',status='REVIEW_BLOCKED',
               historical='NOT_VERIFIED',current_boundary='NOT_PERFORMED',
               reason='HISTORICAL_REVIEW_REJECTED',plan_executed=False,
               actual_dispatch=False,live_admission='DENIED',product_gate='OPEN')
    prior = admission.review(plan,receipt,identity,now,cancelled=cancelled,
                             attempts_used=attempts_used,operation=operation,
                             counter_report=counter_report,syscall_report=syscall_report)
    if prior['status'] != 'MOCK_REVIEW_COMPLETE':
        return out
    out['historical']='HISTORICAL_CONSISTENT_ONLY'
    if not _sources_match():
        out['reason']='BOUNDARY_SOURCE_MISMATCH'
        return out
    try:
        observed=boundary.run_probe()
    except Exception:
        out.update(reason='CURRENT_PROBE_ERROR',current_boundary='NOT_VERIFIED')
        return out
    if not _sources_match():
        out.update(reason='BOUNDARY_SOURCE_MISMATCH',current_boundary='NOT_VERIFIED')
        return out
    if not _valid_probe(observed):
        out.update(reason='CURRENT_BOUNDARY_NOT_VERIFIED',current_boundary='NOT_VERIFIED')
        return out
    out.update(status='SYNTHETIC_READINESS_PARTIAL_PASS',reason='LIVE_REQUIREMENTS_OPEN',
               current_boundary='SYNTHETIC_PARTIAL_PASS')
    return out
