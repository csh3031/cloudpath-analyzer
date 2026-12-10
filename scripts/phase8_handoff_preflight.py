"""Validate local H3/H4 handoff files without running Phase 8 checks."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from zipfile import BadZipFile, ZipFile


SHA256 = re.compile(r'[0-9a-f]{64}')
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_EXPANDED = 128 * 1024 * 1024
MAX_METADATA = 4 * 1024 * 1024
MAX_ENTRIES = 4096


class HandoffError(ValueError):
    """The supplied handoff artifacts failed a consistency check."""


def require(ok, message):
    if not ok:
        raise HandoffError(message)


def safe_member(name):
    path = PurePosixPath(name)
    require(bool(path.parts) and not path.is_absolute() and str(path) == name
            and not {'..', '.'} & set(path.parts)
            and all('\\' not in part and ':' not in part and part == part.strip()
                    and not any(ord(c) < 32 for c in part) for part in path.parts),
            'ZIP 또는 매니페스트의 경로 형식이 올바르지 않습니다.')
    return path


def check_file(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= limit,
            '일반 파일과 크기 제한을 확인하세요.')


def read_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'JSON에 중복 필드가 있습니다.')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def read_checked_archive(path, expected, metadata_names, *, include_payload=False):
    require(SHA256.fullmatch(expected), '독립적으로 확인한 SHA-256을 사용하세요.')
    check_file(path, MAX_ARCHIVE)
    with path.open('rb') as stream:
        require(file_digest(stream, 'sha256').hexdigest() == expected, 'ZIP의 외부 SHA-256이 일치하지 않습니다.')
        stream.seek(0)
        with ZipFile(stream) as archive:
            return read_verified_members(archive, metadata_names, include_payload=include_payload)


def read_verified_members(archive, metadata_names, *, include_payload=False):
    entries = archive.infolist()
    require(len(entries) <= MAX_ENTRIES and sum(e.file_size for e in entries) <= MAX_EXPANDED,
            'ZIP 항목 수 또는 압축 해제 크기 제한을 초과했습니다.')
    entries_by_name = {e.filename: e for e in entries}
    require(len(entries) == len(entries_by_name), 'ZIP에 중복 항목이 있습니다.')
    for entry in entries:
        safe_member(entry.filename)
        require(entry.filename == entry.orig_filename and not entry.is_dir()
                and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG),
                'ZIP에는 일반 파일만 포함할 수 있습니다.')
    for name in ('SHA256SUMS', *metadata_names):
        require(name in entries_by_name and entries_by_name[name].file_size <= MAX_METADATA,
                '필수 ZIP 증거 파일 또는 메타데이터를 확인하세요.')

    declared = {}
    for line in archive.read('SHA256SUMS').decode('utf-8').splitlines():
        expected_digest, delim, name = line.partition('  ')
        require(delim and SHA256.fullmatch(expected_digest) and name not in declared,
                'ZIP 내부 SHA256SUMS의 형식 또는 항목이 올바르지 않습니다.')
        declared[name] = expected_digest
    require(set(declared) == entries_by_name.keys() - {'SHA256SUMS'},
            'ZIP 파일 목록과 내부 SHA256SUMS가 일치하지 않습니다.')
    for name, digest in declared.items():
        with archive.open(entries_by_name[name]) as stream:
            require(file_digest(stream, 'sha256').hexdigest() == digest,
                    'ZIP 내부 SHA-256이 일치하지 않습니다.')
    metadata = {name: archive.read(name) for name in metadata_names}
    if include_payload:
        metadata['payload_digests'] = {
            name.removeprefix('payload/'): digest for name, digest in declared.items()
            if name.startswith('payload/')
        }
    return metadata


def source_manifest(raw):
    manifest = read_json(raw)
    require(isinstance(manifest, dict) and 'project_manifest.json' in manifest
            and len(manifest) <= MAX_ENTRIES, '관리 소스 매니페스트가 올바르지 않습니다.')
    private_dirs = {'.git', '.venv', '.aws', '.env', '.codex', '.agents', '.ssh', '.terraform'}
    for name, digest in manifest.items():
        path = safe_member(name)
        require(not private_dirs.intersection(part.lower() for part in path.parts)
                and isinstance(digest, str) and SHA256.fullmatch(digest),
                '허용되는 관리 소스 경로와 SHA-256을 확인하세요.')
    return manifest


def verify_source(root, target):
    root = root.resolve(strict=True)
    require(root.is_dir(), '프로젝트 폴더를 확인하세요.')
    for name, expected in target.items():
        file = root / name
        require(file.resolve(strict=True) == file, '관리 소스에 심볼릭 링크가 있습니다.')
        check_file(file, MAX_ARCHIVE)
        with file.open('rb') as stream:
            require(file_digest(stream, 'sha256').hexdigest() == expected, '적용된 관리 소스 SHA-256이 일치하지 않습니다.')


def prepare_handoff(root, package, package_hash, report, report_hash):
    kit = read_checked_archive(package, package_hash, ('baseline.json', 'target.json'), include_payload=True)
    evidence = read_checked_archive(report, report_hash, ('summary.json',))
    baseline, target = (source_manifest(kit[name]) for name in ('baseline.json', 'target.json'))
    summary = read_json(evidence['summary.json'])
    require(isinstance(summary, dict), '검수 보고서의 요약 형식이 올바르지 않습니다.')
    status = summary.get('status')
    require(isinstance(status, str) and re.fullmatch(r'APPLY_AND_H3_H4_[A-Z0-9_]+_PASS', status)
            and summary.get('rollback') == 'NOT_NEEDED' and summary.get('live_admission') == 'DENIED'
            and summary.get('release_approval') == 'PENDING',
            '적용 성공·롤백 불필요·실서비스 미승인 상태의 WSL 보고서가 필요합니다.')
    base_digest, target_digest = (sha256(kit[name]).hexdigest() for name in ('baseline.json', 'target.json'))
    require(summary.get('base_manifest_sha256') == base_digest
            and summary.get('target_manifest_sha256') == target_digest
            and summary.get('before_managed_files') == len(baseline)
            and summary.get('after_managed_files') == len(target),
            'WSL 보고서와 패키지 매니페스트가 일치하지 않습니다.')
    if re.fullmatch(r'APPLY_AND_H3_H4_INTEGRATION_RC[0-9]+_PASS', status) or kit['payload_digests']:
        require(baseline.keys() <= target.keys(), '관리 소스 삭제는 통합 인계에서 허용되지 않습니다.')
        changes = {name: digest for name, digest in target.items() if baseline.get(name) != digest}
        require(kit['payload_digests'] == changes, '패치 payload가 목표 변경 목록과 일치하지 않습니다.')
        require(summary.get('changed_files') == sorted(changes),
                'WSL 보고서의 변경 파일 목록이 일치하지 않습니다.')
    verify_source(root, target)
    return {
        'schema': 'cloudpath-phase8-handoff-v1',
        'local_status': 'SOURCE_AND_ARTIFACTS_MATCH',
        'apply_package_sha256': package_hash,
        'wsl_report_sha256': report_hash,
        'target_manifest_sha256': target_digest,
        'managed_files': len(target),
        'phase8': {f'8-{stage}': 'NOT_PERFORMED' for stage in 'ABCDE'},
        'security_acceptance': {f'S8-{case:02}': 'NOT_PERFORMED' for case in range(1, 10)},
        'independent_security_acceptance': {f'SEC-UV-{case:02}': 'NOT_PERFORMED' for case in range(1, 5)},
        'phase8_admission': 'PENDING',
        'live_admission': 'DENIED',
        'release_approval': 'PENDING',
    }


def main():
    parser = argparse.ArgumentParser(description='Phase 8 인계용 관리 소스와 승인된 패키지·적용 보고서의 지문을 대조합니다.')
    parser.add_argument('--root', required=True, type=Path, help='검수를 통과해 적용된 프로젝트 폴더')
    parser.add_argument('--package', required=True, type=Path, help='적용 ZIP')
    parser.add_argument('--package-sha256', required=True, help='별도 확인한 적용 ZIP SHA-256')
    parser.add_argument('--report', required=True, type=Path, help='사용자 WSL 검수 ZIP')
    parser.add_argument('--report-sha256', required=True, help='보고서 전달 시 별도 확인한 SHA-256')
    args = parser.parse_args()
    try:
        result = prepare_handoff(args.root, args.package, args.package_sha256, args.report, args.report_sha256)
    except HandoffError as err:
        print(f'인계 파일 확인 실패 · {err}', file=sys.stderr)
        return 1
    except (BadZipFile, OSError, RuntimeError, ValueError):
        print('인계 파일 확인 실패 · ZIP 읽기 또는 관리 소스 파일을 확인하세요.', file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
