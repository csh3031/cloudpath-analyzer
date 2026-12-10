"""Validate local browser timing evidence for the fixed Phase 8 Terraform inputs."""

from hashlib import sha256
from math import isfinite

from scripts.phase8_local_performance import ROUNDS, SIZES, project_zip, summarize
from backend.iac.upload_snapshot import load_project_snapshot
import base64

SCHEMA = 'cloudpath-browser-render-v1'
MEASURE = 'cloudpath-topology-render'
METRICS = ('navigation_to_render_ms', 'render_ms', 'navigation_to_frame_ms', 'render_to_frame_ms')
PROFILE_MANIFEST = 'browser-render-inputs.json'
REPORT = 'browser-render.json'


def inputs(sample):
    """Generate the same three synthetic ZIPs used by the server benchmark."""
    for name, count in SIZES:
        archive = project_zip(sample, count)
        entry = dict(name=f'render-{name}.zip', content_base64=base64.b64encode(archive).decode('ascii'))
        resources, identity, _ = load_project_snapshot(entry, root='.')
        yield (dict(name=name, resources=count, archive_sha256=sha256(archive).hexdigest(),
                    input_identity=identity,
                    subnet_count=sum(resource.resource_type=='subnet' for resource in resources)), archive)


def validate_report(report, sample, scope):
    if (report.get('schema'), report.get('scope'), report.get('outcome'), report.get('target'),
        report.get('measure')) != (SCHEMA, scope, 'MEASURED', 'NOT_APPROVED', MEASURE):
        raise ValueError('브라우저 계측 상태 또는 실행 범위가 일치하지 않습니다.')
    if report['viewport'] != {'width':1500,'height':1100} or report['headless'] is not (scope == 'LINUX_DEVELOPMENT'):
        raise ValueError('브라우저 계측 화면 조건이 일치하지 않습니다.')
    for row, (profile, _) in zip(report['cases'], inputs(sample), strict=True):
        if any(row[key] != value for key, value in profile.items()):
            raise ValueError('브라우저 계측의 입력 지문 또는 리소스 수가 다릅니다.')
        for sequence, metric in enumerate([row['first'], *row['samples']]):
            if metric['run'] != sequence or metric['subnet_regions'] != profile['subnet_count']:
                raise ValueError('브라우저 계측 반복 순서 또는 표시된 서브넷 수가 다릅니다.')
            values = [metric[key] for key in METRICS]
            if any(type(value) not in (int,float) or not isfinite(value) or not 0 <= value <= 60000 for value in values):
                raise ValueError('브라우저 계측 값이 유효하지 않습니다.')
            before, duration, frame, after = values
            if duration > before+0.01 or frame<before or abs((frame-before)-after)>0.01:
                raise ValueError('구조도 표시 계측의 시각 순서가 다릅니다.')
        if len(row['samples'])!=ROUNDS or any(
                row['timing'][key]!=summarize([value[key] for value in row['samples']]) for key in METRICS):
            raise ValueError('브라우저 성능 집계가 원시값과 다릅니다.')
    return report
