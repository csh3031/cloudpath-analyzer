"""Single local Workspace calculation with a bounded process lifetime."""

import json
import multiprocessing
from pickle import PickleError
import secrets
import sys
from threading import Lock, Thread, Timer
from time import monotonic

from backend.iac.upload_snapshot import MAX_BODY
from backend.iac.workspace_process import ScriptWorker

TIME_LIMIT = 60
RESULT_LIMIT = MAX_BODY
USE_SCRIPT_WORKER = sys.platform == 'win32'


def _calculate(sender, app, body, *, analysis=None, result_limit=RESULT_LIMIT):
    if analysis is None:
        from backend.iac.path_workspace import analyze_workspace
        analysis = analyze_workspace

    with sender:
        try:
            result = analysis(app, body)
            data = json.dumps({'state': 'completed', 'result': result}, ensure_ascii=False).encode()
            if len(data) > result_limit:
                data = b'{"state":"result_limit"}'
        except (ValueError, TypeError, UnicodeError, TimeoutError):
            data = b'{"state":"invalid"}'
        except Exception:
            data = b'{"state":"failed"}'
        sender.send_bytes(data)


def _receive_request(request, sender, calculate):
    # The sending end is private to the parent. The browser only supplies JSON
    # values, which the parent serializes along with its own app and function.
    with sender:
        try:
            with request:
                app, body, options = request.recv()
        except (EOFError, OSError, PickleError):
            return
        calculate(sender, app, body, **options)


def _start_spawn_worker(app, body, options, result_limit):
    context = multiprocessing.get_context('spawn')
    receiver, sender = context.Pipe(duplex=False)
    try:
        request, writer = context.Pipe(duplex=False)
    except BaseException:
        receiver.close()
        sender.close()
        raise

    def close_channels():
        receiver.close()
        writer.close()

    try:
        process = context.Process(target=_receive_request, args=(request, sender, _calculate), daemon=True)
        process.start()
    except BaseException:
        close_channels()
        raise
    finally:
        request.close()
        sender.close()

    def read_result():
        with receiver:
            with writer:
                writer.send((app, body, options))
            return receiver.recv_bytes(result_limit)

    return process, read_result, close_channels


class WorkspaceJobs:
    def __init__(self, *, result_limit=RESULT_LIMIT):
        self.job = None
        self.lock = Lock()
        self.result_limit = result_limit

    def start(self, app, body, *, analysis=None):
        with self.lock:
            return self._start(app, body, analysis=analysis)

    def calculate(self, app, body, *, analysis=None):
        """Use the same worker limit for a caller that expects a single response."""
        deadline = monotonic() + TIME_LIMIT
        with self.lock:
            status, answer = self._start(app, body, analysis=analysis, deadline=deadline)
            if status != 202:
                return status, answer
            reader = self.job[2]
            token = answer['job_id']

        reader.join(max(0, deadline - monotonic()))
        with self.lock:
            if monotonic() >= deadline:
                if self.job is not None and self.job[0] == token:
                    self._clear()
                status, result = 404, None
            else:
                status, result = self._handle(token, cancel=False)
            if status == 200:
                return status, result['result']
            if analysis is not None and status == 400:
                raise ValueError('Invalid analysis input')
            if analysis is not None and status == 500:
                raise RuntimeError('Analysis calculation failed')
            if status == 202:
                self._clear()
            if status in (202, 404):
                message = '통합 경로 분석의 제한 시간이 지났습니다.' if analysis is None else '분석의 제한 시간이 지났습니다.'
                return 504, {'error': message}
            return status, result

    def _start(self, app, body, *, analysis=None, deadline=None):
        if self.job is not None:
            return 409, {'error': '서버에서 처리 중인 분석이 있습니다.'}
        if analysis is None and body.get('input_identity') != app.identity:
            return 400, {'error': '현재 입력 지문을 확인하세요.'}
        if deadline is None:
            deadline = monotonic() + TIME_LIMIT
        options = {} if analysis is None else {'analysis': analysis}
        if self.result_limit != RESULT_LIMIT:
            options['result_limit'] = self.result_limit
        if USE_SCRIPT_WORKER:
            process = ScriptWorker()
            close_channels = process.close

            def read_result():
                return process.exchange((_calculate, app, body, options), self.result_limit)
        else:
            process, read_result, close_channels = _start_spawn_worker(app, body, options, self.result_limit)
        token = secrets.token_hex(16)
        result = []

        def exchange():
            try:
                result.append(json.loads(read_result()))
            except (EOFError, OSError, ValueError, TypeError, AttributeError, PickleError):
                result.append({'state': 'failed'})

        reader = Thread(target=exchange, daemon=True)
        try:
            reader.start()
        except BaseException:
            process.kill()
            process.join()
            close_channels()
            process.close()
            raise
        expiry = Timer(max(0, deadline - monotonic()), self._expire, args=(token,))
        expiry.daemon = True
        self.job = (token, process, reader, result, expiry)
        try:
            expiry.start()
        except BaseException:
            self._clear()
            raise
        return 202, {'job_id': token}

    def _expire(self, token):
        with self.lock:
            if self.job is not None and self.job[0] == token:
                self._clear()

    def clear(self):
        with self.lock:
            self._clear()

    def _clear(self):
        if self.job is None:
            return
        _, process, reader, _, expiry = self.job
        expiry.cancel()
        if process.is_alive():
            process.kill()
        process.join()
        reader.join()
        process.close()
        self.job = None

    def handle(self, body, *, cancel, peek=False):
        if not isinstance(body, dict) or set(body) != {'job_id'} or not isinstance(body['job_id'], str):
            return 400, {'error': '분석 작업 식별자를 확인하세요.'}
        with self.lock:
            return self._handle(body['job_id'], cancel=cancel, peek=peek)

    def _handle(self, token, *, cancel, peek=False):
        if self.job is None or not secrets.compare_digest(
                self.job[0].encode(), token.encode()):
            return 404, {'error': '분석 작업이 없거나 보관 시간이 지났습니다.'}
        if cancel:
            self._clear()
            return 200, {'state': 'cancelled'}
        result = self.job[3]
        if not result:
            return 202, {'state': 'running'}
        answer = result[0]
        if peek and answer['state'] == 'completed':
            return 200, {'state': 'ready'}
        self._clear()
        errors = {
            'invalid': (400, '통합 경로 입력 오류. 현재 지문, 입력 필드와 증거 파일을 확인하세요.'),
            'result_limit': (422, '분석 결과가 보관 한도를 넘었습니다.'),
            'failed': (500, '서버 계산에 실패했습니다.'),
        }
        if answer['state'] in errors:
            status, error = errors[answer['state']]
            return status, {'error': error}
        return 200, answer
