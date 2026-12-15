"""Exercise interleaved Terraform uploads and path analysis through the local HTTP service."""

import argparse
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.phase8_browser_render import inputs
from scripts.phase8_local_performance import FLAGS, LocalClient, context, milliseconds, upload_body, wait_for_port

SCHEMA = 'cloudpath-phase8-mixed-load-v1'
REPORT = 'mixed-load.json'
CYCLES = 6
WORKSPACE = '/api/path-workspace'
UPLOAD = '/api/upload'
SCOPES = ('LINUX_DEVELOPMENT', 'WSL_USER')


def profiles(sample):
    return [(profile, archive) for profile, archive in inputs(sample)
            if profile['name'] in ('small', 'near_limit')]


def expect(actual, expected, step):
    if actual != expected:
        raise ValueError(f'{step} · 기대 {expected!r}, 결과 {actual!r}')


def post(client, route, snapshot, data, expected):
    status, result = client.post(route, snapshot, data)
    expect(status, expected, route)
    return result


def wait_ready(client, route, snapshot, job):
    deadline = monotonic() + 15
    while monotonic() < deadline:
        status, result = client.post(route, snapshot, job)
        if status == 200:
            return result
        expect(status, 202, route)
        sleep(.03)
    raise ValueError(f'{route} · 검수 대기 시간 초과')


def verify_snapshot(client, snapshot, profile):
    actual = context(client)
    expect(actual['input_identity'], profile['input_identity'], '구성 지문')
    expect(actual['snapshot']['resource_count'], profile['resources'], '구성 리소스')
    expect(actual['token'] == snapshot['token'], True, '현재 세션 일치')
    status, document = client.get('/')
    expect(status, 200, '구조도 문서')
    expect(profile['input_identity'].encode('ascii') in document, True, '구조도 입력 지문')


def trace_params(snapshot):
    ports = {endpoint['ip']: index for index, endpoint in enumerate(snapshot['endpoints'])}
    return dict(source=ports['10.0.1.10'], destination=ports['10.0.2.20'], protocol='tcp',
                source_port=49152, destination_port=443, **FLAGS)


def start_workspace(client, snapshot):
    body = dict(input_identity=snapshot['input_identity'], mode='iac_direct',
                params=trace_params(snapshot), files={})
    job = post(client, WORKSPACE + '/start', snapshot, body, 202)
    post(client, WORKSPACE + '/start', snapshot, body, 409)
    return job


def check_trace(trace, profile):
    expect(trace['input_identity'], profile['input_identity'], 'Packet Trace 입력 지문')
    expect(trace['predicted_connectivity'], 'REACHABLE', 'Packet Trace 판정')
    return sha256(json.dumps(trace, sort_keys=True).encode()).hexdigest()


def collect_workspace(client, snapshot, job, profile):
    reply = wait_ready(client, WORKSPACE + '/status', snapshot, job)
    expect(reply['state'], 'completed', '통합 경로 분석')
    workspace = reply['result']
    expect(workspace['input_identity'], profile['input_identity'], '통합 경로 입력 지문')
    return check_trace(workspace['result'], profile)


def cycle(client, before, current, alternate, number):
    start = monotonic()
    old, _ = current
    new, archive = alternate
    verify_snapshot(client, before, old)
    path_job = start_workspace(client, before)
    body = upload_body(before, archive)
    discarded = post(client, UPLOAD + '/start', before, body, 202)
    cancelled = post(client, UPLOAD + '/cancel', before, discarded, 200)
    expect(cancelled['state'], 'cancelled', '구성 준비 취소')
    post(client, UPLOAD + '/status', before, discarded, 404)
    verify_snapshot(client, before, old)
    cancel_ms = milliseconds(start)

    replacement = post(client, UPLOAD + '/start', before, body, 202)
    ready = wait_ready(client, UPLOAD + '/status', before, replacement)
    expect(ready['state'], 'ready', '교체될 구성 준비')
    verify_snapshot(client, before, old)
    previous_result = None
    if number % 2:
        previous_result = collect_workspace(client, before, path_job, old)
    after = post(client, UPLOAD + '/commit', before, replacement, 200)
    expect(after['token'] != before['token'], True, '구성 교체 후 새 세션')
    verify_snapshot(client, after, new)
    post(client, WORKSPACE + '/status', after, path_job, 404)
    next_job = start_workspace(client, after)
    workspace_digest = collect_workspace(client, after, next_job, new)
    trace = post(client, '/api/analyze', after, dict(trace_params(after), input_identity=after['input_identity']), 200)
    trace_digest = check_trace(trace, new)
    expect(trace_digest, workspace_digest, '통합 경로와 Packet Trace 결과 지문')
    return after, dict(cycle=number, before=old['input_identity'], after=new['input_identity'],
                       cancelled_upload_http=200, cancelled_upload_status_http=404,
                       workspace_busy_http=409, upload_commit_http=200, old_workspace_status_http=404,
                       old_context_preserved=True, session_rotated=True,
                       prior_workspace_sha256=previous_result, workspace_sha256=workspace_digest,
                       packet_trace_sha256=trace_digest, cancel_and_verify_ms=cancel_ms,
                       total_ms=milliseconds(start))


def validate_report(report, sample, scope):
    if (report['schema'], report['scope'], report['outcome'], report['target']) != (
            SCHEMA, scope, 'MEASURED', 'NOT_APPROVED') or scope not in SCOPES:
        raise ValueError('혼합 부하 검수 범위 또는 상태 오류')
    known = [profile for profile, _ in profiles(sample)]
    expect(report['profiles'], known, '혼합 부하 입력 근거')
    hashes = {}
    prior_digests = []
    for number, row in enumerate(report['cycles'], 1):
        old, new = known[(number - 1) % 2], known[number % 2]
        expect((row['cycle'], row['before'], row['after']),
               (number, old['input_identity'], new['input_identity']), '반복 순서 및 지문')
        expect(tuple(row[key] for key in ('cancelled_upload_http', 'cancelled_upload_status_http',
                                          'workspace_busy_http', 'upload_commit_http',
                                          'old_workspace_status_http')), (200, 404, 409, 200, 404), '상태 코드')
        if row['old_context_preserved'] is not True or row['session_rotated'] is not True:
            raise ValueError('구성 보존 또는 세션 교체 오류')
        digest = row['packet_trace_sha256']
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('Packet Trace 근거 지문 오류')
        expect(row['workspace_sha256'], digest, '통합 경로 비교')
        expect(hashes.setdefault(new['input_identity'], digest), digest, '반복 분석 결과 일치')
        prior_digests.append((old['input_identity'], row['prior_workspace_sha256'] if number % 2 else None))
        if not number % 2:
            expect(row['prior_workspace_sha256'], None, '교체 시 이전 분석 미회수')
        durations = row['cancel_and_verify_ms'], row['total_ms']
        if any(type(value) not in (int, float) or not isfinite(value) for value in durations) or not (
                0 < durations[0] < durations[1]):
            raise ValueError('혼합 부하 시간 증거 오류')
    expect(len(report['cycles']), CYCLES, '혼합 부하 반복 횟수')
    expect(len(set(hashes.values())), len(known), '입력별 분석 지문 구별')
    for identity, prior in prior_digests[::2]:
        expect(prior, hashes[identity], '취소가 보존한 통합 경로 결과')
    return report


def measure(report, sample):
    selected = profiles(sample)
    report['profiles'] = [profile for profile, _ in selected]
    with TemporaryDirectory(prefix='cloudpath-mixed-') as work:
        log = Path(work) / 'server.log'
        with log.open('w') as stream:
            launched = monotonic()
            process = subprocess.Popen([sys.executable, '-B', 'scripts/serve_cloudpath.py', '--port', '0'],
                                       cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT)
        try:
            client = LocalClient(wait_for_port(process, log, launched))
            initial = context(client)
            before = post(client, UPLOAD, initial, upload_body(initial, selected[0][1]), 200)
            for number in range(1, CYCLES + 1):
                before, row = cycle(client, before, selected[(number - 1) % 2], selected[number % 2], number)
                report['cycles'].append(row)
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise ValueError('혼합 부하 서버의 정상 종료 시간 초과')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--scope', choices=SCOPES, required=True)
    args = parser.parse_args()
    sample = (ROOT / 'samples/terraform/session_demo.tf').read_bytes()
    report = dict(schema=SCHEMA, scope=args.scope, outcome='MEASURED', target='NOT_APPROVED', cycles=[])
    try:
        measure(report, sample)
        validate_report(report, sample, args.scope)
    except (KeyError, OSError, ValueError, RuntimeError) as error:
        report.update(outcome='FAILED', error=f'{type(error).__name__} / {error}')
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return int(report['outcome'] != 'MEASURED')


if __name__ == '__main__':
    sys.exit(main())
