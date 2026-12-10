"""Measure the normal local upload, topology document and Packet Trace API with synthetic inputs."""

import argparse
import base64
from hashlib import sha256
from io import BytesIO
import json
from math import ceil
import os
from pathlib import Path
import platform
import re
import resource
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'cloudpath-local-performance-v1'
SIZES = (('small', 15), ('complex', 81), ('near_limit', 300))
ROUNDS = 5
STAGES = ('upload_ms', 'topology_document_ms', 'packet_trace_ms')
FLAGS = dict(complete_config=True, complete_nacl_config=True, complete_routing_config=True,
             assume_direct_private=True, assume_tracked_response=True,
             assume_unmodified_default_nacl=False)


def project_zip(sample, count):
    """Build byte-stable synthetic ZIPs with a common reachable trace and distinct subnets."""
    baseline = sample.count(b'\nresource "')
    if not baseline <= count <= 301:
        raise ValueError('지원하는 합성 리소스 범위를 확인하세요.')
    additions = []
    for number in range(count - baseline):
        octet, suffix = divmod(number, 16)
        additions.append(f'resource "aws_subnet" "perf_{number:03d}" {{\n'
                         f'  vpc_id = aws_vpc.main.id\n  cidr_block = "10.0.{octet + 16}.{suffix * 16}/28"\n}}\n')
    buffer = BytesIO()
    info = ZipInfo('main.tf', (2026, 1, 1, 0, 0, 0))
    info.compress_type = ZIP_DEFLATED
    with ZipFile(buffer, 'w') as archive:
        archive.writestr(info, sample + b'\n' + ''.join(additions).encode('ascii'))
    return buffer.getvalue()


def summarize(samples):
    if len(samples) != ROUNDS:
        raise ValueError('반복 계측 개수가 일치하지 않습니다.')
    values = sorted(samples)
    return dict(count=len(values), median_ms=round(median(values), 3),
                p95_ms=round(values[ceil(.95 * len(values)) - 1], 3), max_ms=round(values[-1], 3))


def milliseconds(start):
    return round((monotonic() - start) * 1000, 3)


class LocalClient:
    def __init__(self, port):
        self.origin = f'http://127.0.0.1:{port}'
        self.client = build_opener(ProxyHandler({}))

    def get(self, path):
        return self.exchange(path)

    def post(self, path, context, data):
        request = Request(self.origin + path, json.dumps(data).encode(), {
            'Origin': self.origin, 'Content-Type': 'application/json',
            'X-CloudPath-Token': context['token'],
        })
        status, raw = self.exchange(path, request)
        return status, json.loads(raw)

    def exchange(self, path, request=None):
        try:
            response = self.client.open(request or self.origin + path, timeout=65)
        except HTTPError as error:
            response = error
        with response:
            return response.status, response.read()


def context(client):
    status, value = client.get('/api/context')
    if status != 200:
        raise RuntimeError('로컬 입력 상태를 읽지 못했습니다.')
    return json.loads(value)


def upload_body(snapshot, archive):
    return dict(input_identity=snapshot['input_identity'], root='.',
                files=[dict(name='phase8-synthetic.zip',
                            content_base64=base64.b64encode(archive).decode('ascii'))])


def measure_case(client, sample, label, count):
    archive = project_zip(sample, count)
    records = []
    baseline = None
    for run in range(ROUNDS + 1):
        before = context(client)
        body = upload_body(before, archive)
        start = monotonic()
        status, after = client.post('/api/upload', before, body)
        upload = milliseconds(start)
        if status != 200 or after['snapshot']['resource_count'] != count:
            raise RuntimeError(f'{label} 합성 ZIP 등록 실패 · HTTP {status}')
        start = monotonic()
        status, document = client.get('/')
        topology = milliseconds(start)
        if status != 200 or after['input_identity'].encode('ascii') not in document:
            raise RuntimeError(f'{label} 구조도 문서의 입력 지문 불일치')
        ips = {item['ip']: i for i, item in enumerate(after['endpoints'])}
        params = dict(source=ips['10.0.1.10'], destination=ips['10.0.2.20'], protocol='tcp',
                      source_port=49152, destination_port=443, input_identity=after['input_identity'], **FLAGS)
        start = monotonic()
        status, trace = client.post('/api/analyze', after, params)
        duration = milliseconds(start)
        if status != 200 or trace.get('predicted_connectivity') != 'REACHABLE' or trace.get('input_identity') != after['input_identity']:
            raise RuntimeError(f'{label} Packet Trace 결과 불일치')
        fingerprint = sha256(json.dumps(trace, sort_keys=True).encode()).hexdigest()
        if baseline is None:
            baseline = fingerprint
        if baseline != fingerprint:
            raise RuntimeError(f'{label} 반복 분석 결과 불일치')
        records.append(dict(run=run, upload_ms=upload, topology_document_ms=topology, packet_trace_ms=duration))
    return dict(name=label, resources=count, archive_sha256=sha256(archive).hexdigest(),
                input_identity=after['input_identity'], analysis_sha256=baseline,
                topology_document_bytes=len(document), warm_up=records[0], samples=records[1:],
                timing={name: summarize([row[name] for row in records[1:]]) for name in STAGES})


def verify_bounds(client, sample):
    before = context(client)
    status, _ = client.post('/api/upload', before, upload_body(before, project_zip(sample, 301)))
    if status != 400 or context(client) != before:
        raise RuntimeError('한도 초과 요청 이후 입력 상태가 다릅니다.')
    started = monotonic()
    launch, job = client.post('/api/upload/start', before, upload_body(before, project_zip(sample, 300)))
    if launch != 202:
        raise RuntimeError('취소 대상 작업을 시작하지 못했습니다.')
    cancelled, reply = client.post('/api/upload/cancel', before, job)
    after_cancel = milliseconds(started)
    gone, _ = client.post('/api/upload/status', before, job)
    if (cancelled, reply.get('state'), gone) != (200, 'cancelled', 404) or context(client) != before:
        raise RuntimeError('작업 취소 후 이전 입력이 보존되지 않았습니다.')
    return dict(resource_limit_http=status, cancelled_http=cancelled, cancelled_status_http=gone,
                input_preserved=True, cancel_roundtrip_ms=after_cancel)


def proc_status(process):
    try:
        return (process / 'status').read_text()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return ''


def rss_tree_kib(pid):
    # Some environments omit the task/children view. PPid is still available.
    root = Path('/proc')
    tree = {}
    usage = {}
    for process in root.iterdir():
        if not process.name.isdecimal():
            continue
        status = proc_status(process)
        parent = re.search(r'^PPid:[ \t]+(\d+)$', status, re.M)
        rss = re.search(r'^VmRSS:[ \t]+(\d+) kB$', status, re.M)
        if parent and rss:
            child = int(process.name)
            tree.setdefault(int(parent[1]), []).append(child)
            usage[child] = int(rss[1])
    seen, pending, total = set(), [pid], 0
    while pending:
        current = pending.pop()
        if current not in seen:
            seen.add(current)
            total += usage.get(current, 0)
            pending.extend(tree.get(current, ()))
    return total


def observe_memory(pid, done, metrics):
    while not done.is_set():
        rss = rss_tree_kib(pid)
        if rss > 0:
            metrics['samples'] += 1
            metrics['peak_rss_tree_kib'] = max(metrics['peak_rss_tree_kib'], rss)
        done.wait(.05)


def wait_for_port(process, log, launched):
    done = Event()
    while process.poll() is None and monotonic() - launched < 10:
        match = re.search(r'http://localhost:(\d+)/', log.read_text())
        if match:
            return int(match[1])
        done.wait(.025)
    raise RuntimeError('계측용 로컬 서버가 시작되지 않았습니다.')


def measure(report):
    if sys.platform != 'linux':
        raise RuntimeError('이 계측기는 Linux 또는 WSL의 /proc이 필요합니다.')
    sample = (ROOT/'samples/terraform/session_demo.tf').read_bytes()
    report.update(environment=dict(os=platform.release(), python=platform.python_version(),
                                  logical_cpus=os.cpu_count(), architecture=platform.machine()),
                  base_fixture_sha256=sha256(sample).hexdigest(), cases=[])
    with TemporaryDirectory(prefix='cloudpath-perf-') as work:
        log = Path(work)/'server.log'
        with log.open('w') as stream:
            usage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
            started = monotonic()
            process = subprocess.Popen([sys.executable, '-B', 'scripts/serve_cloudpath.py', '--port', '0'],
                                       cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT)
        done = Event()
        memory = dict(samples=0, peak_rss_tree_kib=0, sampling_interval_ms=50)
        sampler = Thread(target=observe_memory, args=(process.pid, done, memory))
        sampler.start()
        try:
            client = LocalClient(wait_for_port(process, log, started))
            context(client)
            report['startup_ms'] = milliseconds(started)
            for label, count in SIZES:
                report['cases'].append(measure_case(client, sample, label, count))
            report['boundary'] = verify_bounds(client, sample)
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            finally:
                done.set()
                sampler.join(timeout=1)
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        report['resources'] = dict(**memory, cpu_seconds=round(
            usage.ru_utime + usage.ru_stime - usage_before.ru_utime - usage_before.ru_stime, 3))
        if process.returncode != 0 or not memory['samples']:
            raise RuntimeError('계측용 로컬 서버 종료 또는 메모리 계측을 확인하지 못했습니다.')


def inspect_docker_runtime():
    """Attest the measured image source and local restrictions from inside the container."""
    raw = Path('/usr/share/cloudpath/runtime-source.json').read_bytes()
    runtime = json.loads(raw)
    files = runtime['files']
    if os.getuid() != 10001 or os.getgid() != 10001:
        raise RuntimeError('Docker 계측에는 비관리자 UID/GID 10001이 필요합니다.')
    interfaces = sorted(name for name in os.listdir('/sys/class/net'))
    if interfaces != ['lo']:
        raise RuntimeError('Docker 계측은 loopback 인터페이스만 허용합니다.')
    self_status = Path('/proc/self/status').read_text()
    if not re.search(r'^CapEff:\s+0+$', self_status, re.M) or not re.search(r'^NoNewPrivs:\s+1$', self_status, re.M):
        raise RuntimeError('Docker 계측의 권한 제한을 확인할 수 없습니다.')
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    root_mount = next((row.split()[5].split(',') for row in mounts if row.split()[4] == '/'), [])
    if 'ro' not in root_mount:
        raise RuntimeError('Docker 계측에는 읽기 전용 루트가 필요합니다.')
    for name in ('scripts/phase8_local_performance.py', 'scripts/serve_cloudpath.py',
                 'samples/terraform/session_demo.tf'):
        if sha256((ROOT/name).read_bytes()).hexdigest() != files.get(name):
            raise RuntimeError('Docker 계측 파일의 지문이 이미지 기록과 일치하지 않습니다.')
    return dict(uid=os.getuid(), gid=os.getgid(), interfaces=interfaces, readonly_root=True,
                capabilities_effective=0, no_new_privileges=True,
                runtime_source_sha256=sha256(raw).hexdigest(),
                source_manifest_sha256=runtime['source_manifest_sha256'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', help='JSON file path or - for stdout')
    parser.add_argument('--scope', required=True, choices=('LINUX_DEVELOPMENT', 'WSL_USER', 'DOCKER_DEVELOPMENT'))
    args = parser.parse_args()
    report = dict(schema=SCHEMA, scope=args.scope, outcome='MEASUREMENT_FAILED', target='NOT_APPROVED')
    try:
        if args.scope == 'DOCKER_DEVELOPMENT':
            report['docker'] = inspect_docker_runtime()
        measure(report)
        report['outcome'] = 'MEASURED'
    except (KeyError, OSError, ValueError, RuntimeError) as error:
        report['error'] = f'{type(error).__name__} · {error}'
    raw = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.output == '-':
        sys.stdout.write(raw)
    else:
        Path(args.output).write_text(raw, encoding='utf-8')
        print('로컬 성능 계측 ' + report['outcome'])
    return 0 if report['outcome'] == 'MEASURED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
