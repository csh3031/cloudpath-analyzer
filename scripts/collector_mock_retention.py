"""Explicit offline retention workflow for one Collector-managed synthetic run."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from hmac import compare_digest
import json
import os
import re
import sys

from scripts import collector_mock_handoff as handoff
from scripts import collector_mock_preflight as preflight
from scripts.collector_mock_delete import DeleteError, delete_mock_run, preview_mock_delete
from scripts.collector_mock_ledger import fcntl
from scripts.collector_mock_lifecycle import LifecycleError, assess_mock_lifecycle, retention_review
from scripts.collector_mock_store import StoreError, store_mock_bundles
from scripts.collector_plan import PlanError


def _summary(status, **fields):
    return dict(schema='cloudpath-collector-mock-retention-v1', mode='MOCK_ONLY',
                status=status, **fields, automatic_delete=False, actual_dispatch=False,
                live_admission='DENIED', product_gate='OPEN', security_measurements='NOT_PERFORMED')


def _intent(action, *parts):
    raw = json.dumps([action, *parts], sort_keys=True, separators=(',', ':')).encode('ascii')
    return sha256(raw).hexdigest()


def _confirm(supplied, expected):
    if (not isinstance(supplied, str) or re.fullmatch(r'[0-9a-f]{64}', supplied) is None
            or not compare_digest(supplied, expected)):
        raise LifecycleError('RETENTION_CONFIRMATION_MISMATCH')


@contextmanager
def _managed_root(root, *, mutation):
    with preflight._private_root(root) as fd:
        if fcntl is None:
            raise LifecycleError('RETENTION_ROOT_LOCK_UNAVAILABLE')
        try:
            mode = fcntl.LOCK_EX if mutation else fcntl.LOCK_SH
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LifecycleError('RETENTION_ROOT_BUSY') from None
        yield fd


def _root_identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def _storage_intent(root, context):
    with _managed_root(root, mutation=False) as fd:
        identity = _root_identity(fd)
        preview = handoff.preview(root, *context, purpose=handoff.PURPOSE)
    return identity, _intent('store-managed-run', identity, preview['confirmation_private'])


def preview_store(root):
    """Require the same terminal synthetic evidence as the existing audit export."""
    return _summary('MANAGED_STORAGE_PREVIEW', scope='COMPLETE_MANAGED_RUN',
                    local_confirmation=_storage_intent(root, preflight._context())[1])


def store(root, confirmation):
    context = preflight._context()
    identity, expected = _storage_intent(root, context)
    _confirm(confirmation, expected)
    with _managed_root(root, mutation=True) as fd:
        if identity != _root_identity(fd):
            raise LifecycleError('RETENTION_ROOT_CHANGED')
        saved = store_mock_bundles(root, *context)
    return _summary('MANAGED_RUN_STORED', run_directory=saved['run_directory'],
                    scope='COMPLETE_MANAGED_RUN')


def review_or_delete(root, run, action, *, session_ended, confirmation=None, **retention):
    if action not in ('review', 'preview-delete', 'delete'):
        raise LifecycleError('INVALID_RETENTION_ACTION')
    with _managed_root(root, mutation=action == 'delete'):
        if action == 'review':
            review = assess_mock_lifecycle(root, run, session_ended=session_ended, **retention)
            if review['action'] == 'EXPLICIT_DELETE_PREVIEW_REQUIRED' and not session_ended:
                review['action'] = 'WAIT_FOR_SESSION_END'
            return _summary('RETENTION_REVIEWED', review=review)
        review = retention_review(session_ended=session_ended, **retention)
        if review['decision'] != 'REVIEW_DELETE':
            raise LifecycleError('RETENTION_DELETE_NOT_ELIGIBLE')
        if not session_ended:
            raise LifecycleError('RETENTION_SESSION_NOT_ENDED')

        preview = preview_mock_delete(root, run)
        private_digest = preview.pop('confirmation_private')
        intent = _intent('delete-managed-run', private_digest, review['policy'], retention.get('expires_at'))
        if action == 'preview-delete':
            return _summary('MANAGED_DELETE_PREVIEW', scope=preview['scope'],
                            file_count=preview['file_count'], directory_count=preview['directory_count'],
                            media_sanitization=preview['media_sanitization'],
                            external_copies='OUTSIDE_MANAGED_SCOPE', local_confirmation=intent)

        _confirm(confirmation, intent)
        result = delete_mock_run(root, run, private_digest)
        return _summary(result['status'], files_removed=result['files_removed'],
                        directories_removed=result['directories_removed'],
                        media_sanitization=result['media_sanitization'],
                        external_copies=result['external_copies'])


def main(argv=None):
    parser = argparse.ArgumentParser(description='독립 Collector의 고정 모의 사본 보관·만료·폐기')
    commands = parser.add_subparsers(dest='action', required=True)
    for action in ('preview-store', 'store', 'review', 'preview-delete', 'delete'):
        command = commands.add_parser(action)
        command.add_argument('--root', required=True, help='사용자가 소유한 기존 Linux 0700 디렉터리')
        if action not in ('preview-store', 'store'):
            command.add_argument('--run', required=True, help='저장 성공 시 발급된 관리 사본 이름')
            command.add_argument('--now', type=int, required=True, help='모의 현재 시각(초)')
            command.add_argument('--session-ended', action='store_true')
            command.add_argument('--policy', choices=('SESSION_ONLY', 'TIMED', 'PERSISTENT'))
            command.add_argument('--expires-at', type=int, help='TIMED의 모의 만료 시각(초)')
    args = parser.parse_args(argv)
    confirmation = None
    if args.action in ('store', 'delete'):
        if sys.stdin.isatty():
            print('같은 작업의 미리보기에서 발급한 확인값을 입력하세요.', file=sys.stderr)
        confirmation = sys.stdin.readline(80).strip()
    try:
        if args.action == 'preview-store':
            report = preview_store(args.root)
        elif args.action == 'store':
            report = store(args.root, confirmation)
        else:
            report = review_or_delete(args.root, args.run, args.action, confirmation=confirmation,
                                      policy=args.policy, now=args.now, session_ended=args.session_ended,
                                      expires_at=args.expires_at)
    except (DeleteError, LifecycleError, PlanError, StoreError) as error:
        print(json.dumps(_summary('RETENTION_ACTION_BLOCKED', reason=str(error)), sort_keys=True))
        return 2
    except OSError:
        print(json.dumps(_summary('RETENTION_ACTION_BLOCKED', reason='RETENTION_FILE_OPERATION_FAILED'), sort_keys=True))
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
