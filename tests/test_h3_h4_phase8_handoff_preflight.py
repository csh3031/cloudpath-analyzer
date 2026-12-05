"""Phase 8 handoff checks accept bound local evidence and keep all gates pending."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

import pytest

from scripts.phase8_handoff_preflight import HandoffError, prepare_handoff


def digest(data):
    return sha256(data).hexdigest()


def packed(path, files, *, checksum_overrides=None):
    checksums = {name: digest(content) for name, content in files.items()}
    checksums.update(checksum_overrides or {})
    with ZipFile(path, 'w') as archive:
        archive.writestr('SHA256SUMS', ''.join(f'{value}  {name}\n' for name, value in checksums.items()))
        for name, data in files.items():
            archive.writestr(name, data)
    return path, digest(path.read_bytes())


def encoded(data):
    return json.dumps(data).encode()


@pytest.fixture()
def evidence(tmp_path):
    root = tmp_path / 'private-root'
    root.mkdir()
    original = b'{}\n'
    final = b'{"development":"pending"}\n'
    (root / 'project_manifest.json').write_bytes(final)
    baseline, target = (encoded({'project_manifest.json': digest(raw)}) for raw in (original, final))
    package = {'baseline.json': baseline, 'target.json': target, 'apply.py': b'raise SystemExit(99)'}
    result = {
        'status': 'APPLY_AND_H3_H4_DEVELOPMENT_PASS',
        'rollback': 'NOT_NEEDED',
        'live_admission': 'DENIED',
        'release_approval': 'PENDING',
        'base_manifest_sha256': digest(baseline),
        'target_manifest_sha256': digest(target),
        'before_managed_files': 1,
        'after_managed_files': 1,
        'path': '/local-only/private',
        'token': 'sensitive-not-for-handoff',
    }
    report = {'summary.json': encoded(result), 'after-python.log': b'local-only-source'}
    return root, package, report


def test_offline_cli_links_both_archives_and_leaves_all_phase8_gates_unperformed(evidence, tmp_path):
    root, package, report = evidence
    package_path, package_sha = packed(tmp_path / 'apply.zip', package)
    report_path, report_sha = packed(tmp_path / 'report.zip', report)
    completed = subprocess.run(
        [sys.executable, 'scripts/phase8_handoff_preflight.py', '--root', str(root),
         '--package', str(package_path), '--package-sha256', package_sha,
         '--report', str(report_path), '--report-sha256', report_sha],
        capture_output=True, text=True, check=True, timeout=10,
    )
    result = json.loads(completed.stdout)
    assert result['local_status'] == 'SOURCE_AND_ARTIFACTS_MATCH'
    assert result['apply_package_sha256'] == package_sha
    assert result['wsl_report_sha256'] == report_sha
    assert result['target_manifest_sha256'] == digest(package['target.json'])
    assert result['managed_files'] == 1
    assert result['phase8'] == {f'8-{stage}': 'NOT_PERFORMED' for stage in 'ABCDE'}
    assert result['security_acceptance'] == {f'S8-{n:02}': 'NOT_PERFORMED' for n in range(1, 10)}
    assert result['independent_security_acceptance'] == {f'SEC-UV-{n:02}': 'NOT_PERFORMED' for n in range(1, 5)}
    assert result['phase8_admission'] == result['release_approval'] == 'PENDING'
    assert result['live_admission'] == 'DENIED'
    assert all(marker not in completed.stdout for marker in ('private', 'local-only', 'sensitive-', 'token'))
    assert {p.name for p in root.iterdir()} == {'project_manifest.json'}


@pytest.mark.parametrize(('mutation', 'error'), [
    ('package_sha', '외부 SHA-256'),
    ('internal_sha', '내부 SHA-256'),
    ('report_baseline', '매니페스트가 일치'),
    ('report_target', '매니페스트가 일치'),
    ('report_failed', 'WSL 보고서'),
    ('report_live', 'WSL 보고서'),
    ('source_modified', '관리 소스 SHA-256'),
    ('source_linked', '심볼릭 링크'),
    ('bad_archive_path', '경로 형식'),
    ('duplicate_manifest', '중복 필드'),
    ('private_manifest_path', '허용되는 관리 소스'),
])
def test_inconsistent_or_unsafe_artifact_is_rejected(evidence, tmp_path, mutation, error):
    root, package, report = evidence
    checksums = {}
    if mutation == 'internal_sha':
        checksums['apply.py'] = '0' * 64
    elif mutation in ('report_baseline', 'report_target', 'report_failed', 'report_live'):
        field, value = {
            'report_baseline': ('base_manifest_sha256', '0' * 64),
            'report_target': ('target_manifest_sha256', '0' * 64),
            'report_failed': ('status', 'FAILED'),
            'report_live': ('live_admission', 'APPROVED'),
        }[mutation]
        report['summary.json'] = encoded(json.loads(report['summary.json']) | {field: value})
    elif mutation == 'source_modified':
        (root / 'project_manifest.json').write_bytes(b'{}')
    elif mutation == 'source_linked':
        managed_file = root / 'project_manifest.json'
        replacement = tmp_path / 'source.json'
        managed_file.rename(replacement)
        managed_file.symlink_to(replacement)
    elif mutation == 'bad_archive_path':
        package['../outside'] = b'must-not-extract'
    elif mutation == 'duplicate_manifest':
        name = 'project_manifest.json'
        target = json.loads(package['target.json'])[name]
        package['target.json'] = f'{{"{name}":"{target}","{name}":"{target}"}}'.encode()
    elif mutation == 'private_manifest_path':
        package['target.json'] = encoded(json.loads(package['target.json']) | {'.aws/credentials': '0' * 64})
    package_path, package_sha = packed(tmp_path / 'apply.zip', package, checksum_overrides=checksums)
    report_path, report_sha = packed(tmp_path / 'report.zip', report)
    if mutation == 'package_sha':
        package_sha = '0' * 64
    with pytest.raises(HandoffError, match=error):
        prepare_handoff(root, package_path, package_sha, report_path, report_sha)
    assert not (tmp_path / 'outside').exists()


def test_cli_failure_returns_nonzero_without_local_paths(tmp_path):
    missing = tmp_path / 'private-evidence-do-not-copy'
    answer = subprocess.run(
        [sys.executable, 'scripts/phase8_handoff_preflight.py', '--root', str(tmp_path),
         '--package', str(missing), '--package-sha256', '0' * 64,
         '--report', str(missing), '--report-sha256', '0' * 64],
        capture_output=True, text=True, timeout=10,
    )
    assert answer.returncode == 1
    assert answer.stdout == ''
    assert '인계 파일 확인 실패' in answer.stderr
    assert missing.name not in answer.stderr
