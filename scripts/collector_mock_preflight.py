"""Reproduce the fixed local Collector QA flow and verify its audit-only ZIP."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
import stat
import sys

from scripts import collector_mock_execution_contract as execution_contract
from scripts import collector_mock_handoff as handoff
from scripts import collector_mock_ledger as ledger
from scripts.collector_mock_bundle import build_mock_bundles
from scripts.collector_mock_ledger_execution import execute_mock_once
from scripts.collector_mock_store import StoreError, _open_root, _platform, _write
from scripts.collector_plan import PlanError, _require, check_mock_candidate

ARCHIVE_NAME = 'collector-mock-audit.zip'
SCHEMA = 'cloudpath-collector-mock-preflight-v1'


def _context():
    fixed = execution_contract._fixture()
    plan, receipt, identity, start = (fixed[name] for name in ('plan', 'receipt', 'identity', 'start'))
    pages = {op: [{key: item[key] for key in ('outcome', 'elapsed_ms', 'cancelled', 'raw')}
                  for item in entries] for op, entries in fixed['fixtures'].items()}
    return plan, receipt, identity, start, pages


def _result(status, **evidence):
    return dict(schema=SCHEMA, status=status, **evidence, actual_dispatch=False,
                live_admission='DENIED', product_gate='OPEN', security_measurements='NOT_PERFORMED')


def _rejection(call, expected, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except PlanError as exc:
        _require(str(exc) == expected, 'PREFLIGHT_REJECTION_MISMATCH')
        return expected
    raise PlanError('PREFLIGHT_NEGATIVE_CONTROL_NOT_REJECTED')


def _admission_controls(plan, receipt, identity, start):
    request = (plan, receipt, identity, start)
    options = dict(cancelled=False, attempts_used=0, operation=plan['operations'][0])
    cases = (
        ('missing_receipt', (plan, None, identity, start), {}, 'INVALID_RECEIPT_FIELDS'),
        ('wrong_scope', (plan, receipt, {**identity, 'region': 'us-west-2'}, start), {}, 'SCOPE_MISMATCH'),
        ('expired', (plan, receipt, identity, plan['expires_at']), {}, 'APPROVAL_EXPIRED_OR_INVALID'),
        ('cancelled', request, {'cancelled': True}, 'CANCELLED_OR_INVALID'),
        ('budget', request, {'attempts_used': plan['max_attempts']}, 'BUDGET_EXHAUSTED_OR_INVALID'),
        ('outside_plan', request, {'operation': 'describe-subnets'}, 'OPERATION_NOT_APPROVED'),
    )
    return {name: _rejection(check_mock_candidate, reason, *params, **(options | overrides))
            for name, params, overrides, reason in cases}


def run(root):
    """Consume one fixed synthetic receipt and prepare a local export confirmation."""
    *context, fixtures = _context()
    plan, receipt, identity, start = context
    expected_audit = execution_contract.review_fixed()
    controls = _admission_controls(*context)
    replay_time = start + 1  # the fixed page is 1 ms and rounds up in the ledger
    existing = ledger.transition(root, plan, receipt, identity, replay_time, 'INSPECT')
    _require(existing['state'] == 'UNREGISTERED', 'PREFLIGHT_RECEIPT_ALREADY_REGISTERED')
    ledger.transition(root, plan, receipt, identity, receipt['approved_at'], 'REGISTER')
    result = execute_mock_once(root, *context, fixtures)
    _require(result['status'] == 'MOCK_COMPLETE' and result['ledger_state'] == 'FINISHED'
             and result['audit_sha256'] == expected_audit, 'PREFLIGHT_AUDIT_NOT_VERIFIED')
    controls['terminal_replay'] = _rejection(ledger.transition, 'LEDGER_STATE_DENIED',
                                             root, plan, receipt, identity, replay_time, 'CLAIM')
    intent = handoff.preview(root, *context, fixtures, purpose=handoff.PURPOSE)
    return _result('MOCK_PREFLIGHT_COMPLETE', controls=controls, attempts=result['attempts'],
                   ledger_state=result['ledger_state'], local_confirmation=intent['confirmation_private'])


@contextmanager
def _private_root(root):
    _platform()
    parent = _open_root(root)
    try:
        yield parent
    finally:
        os.close(parent)


def _verify(data, context, fixtures):
    verification = handoff.verify_transfer(data, *context)
    # Generic recipient verification establishes structural consistency.
    # This entry point also compares exact deterministic fixture output.
    bundle = build_mock_bundles(*context, fixtures)['audit']
    _require(data == handoff._archive(bundle), 'PREFLIGHT_AUDIT_FIXTURE_MISMATCH')
    return _result(verification['status'], archive=ARCHIVE_NAME,
                   archive_sha256=hashlib.sha256(data).hexdigest(), attempts=verification['attempts'],
                   completed_operations=verification['completed_operations'],
                   authenticated_sender=verification['authenticated_sender'],
                   ledger_verified_at_receiver=verification['ledger_verified_at_receiver'])


def export(root, confirmation):
    """Confirm the existing terminal result and create only the fixed audit ZIP."""
    *context, fixtures = _context()
    data = handoff.confirm(root, *context, fixtures, purpose=handoff.PURPOSE, confirmation=confirmation)
    verification = _verify(data, context, fixtures)
    with _private_root(root) as parent:
        created = []
        try:
            _write(parent, ARCHIVE_NAME, data, created)
            os.fsync(parent)
        except BaseException:
            if created:
                try:
                    os.unlink(ARCHIVE_NAME, dir_fd=parent)
                    os.fsync(parent)
                except OSError:
                    raise StoreError('PREFLIGHT_EXPORT_CLEANUP_INCOMPLETE') from None
            raise
    return {**verification, 'status': 'SYNTHETIC_AUDIT_EXPORTED'}


def verify(root):
    """Recheck the public synthetic archive without accessing the sender's ledger."""
    *context, fixtures = _context()
    with _private_root(root) as parent:
        fd = os.open(ARCHIVE_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            _require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= handoff.MAX_ZIP_BYTES,
                     'PREFLIGHT_ARCHIVE_NOT_REGULAR')
            data = stream.read(handoff.MAX_ZIP_BYTES + 1)
    return _verify(data, context, fixtures)


def main(argv=None):
    parser = argparse.ArgumentParser(description='독립 Collector의 고정 오프라인 모의 사전 검수')
    parser.add_argument('action', choices=('run', 'export', 'verify'))
    parser.add_argument('--root', required=True, help='사용자가 소유한 기존 Linux 0700 디렉터리의 절대 경로')
    args = parser.parse_args(argv)
    try:
        if args.action == 'export':
            if sys.stdin.isatty():
                print('run 결과의 local_confirmation 값을 입력하세요.', file=sys.stderr)
            report = export(args.root, sys.stdin.readline(80).strip())
        elif args.action == 'run':
            report = run(args.root)
        else:
            report = verify(args.root)
    except (PlanError, StoreError) as exc:
        print(json.dumps(_result('MOCK_PREFLIGHT_BLOCKED', reason=str(exc)), sort_keys=True))
        return 2
    except OSError:
        print(json.dumps(_result('MOCK_PREFLIGHT_BLOCKED', reason='PREFLIGHT_FILE_OPERATION_FAILED'), sort_keys=True))
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
