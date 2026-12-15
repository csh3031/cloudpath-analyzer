#!/usr/bin/env python3
"""Verify unchanged R6 inputs, download exact public artifacts, and stage an offline build.

No AWS, credential lookup, Docker execution, dependency installation, or publishing.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
from shutil import copyfile
import urllib.error
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
LOCK = HERE / 'docker-release-source.lock.json'
HOSTS = {'pypi.org', 'files.pythonhosted.org', 'deb.debian.org', 'security.debian.org'}
MAX_DOWNLOAD = 64 * 1024 * 1024
REQUIREMENT = re.compile(r'^([A-Za-z0-9_.-]+)==([^\s]+) --hash=sha256:([0-9a-f]{64})$')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def public_url(url):
    p = urllib.parse.urlsplit(url)
    if (p.scheme != 'https' or p.hostname not in HOSTS or p.username or p.password
            or p.port not in (None, 443) or p.fragment):
        raise ValueError('Only the fixed public HTTPS artifact hosts are allowed')
    return url


class FixedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_public(url, limit):
    # Do not discover ambient proxy or authentication configuration.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), FixedRedirect())
    req = urllib.request.Request(public_url(url), headers={'User-Agent': 'CloudPath-R6-Artifact-Preparer/1'})
    with opener.open(req, timeout=45) as response:
        public_url(response.geturl())
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError('Public artifact exceeded its fixed size limit')
        return raw


def fetch_checked(url, expected, destination, expected_size=None):
    destination = Path(destination)
    if destination.exists():
        raise FileExistsError(destination)
    raw = read_public(url, expected_size if expected_size is not None else MAX_DOWNLOAD)
    if ((expected_size is not None and len(raw) != expected_size)
            or sha256(raw).hexdigest() != expected):
        raise ValueError('Public artifact size or SHA-256 mismatch: ' + destination.name)
    with destination.open('xb') as stream:
        stream.write(raw)
    return {'filename': destination.name, 'url': url, 'bytes': len(raw), 'sha256': expected}


def safe_file(root, name):
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or str(path) != name:
        raise ValueError('Unsafe source lock path')
    result = root / name
    if not result.is_file() or result.is_symlink() or result.resolve() != result:
        raise ValueError('Source must be an ordinary pinned file: ' + name)
    return result


def verify_source(root, lock):
    root = root.resolve(strict=True)
    for group in ('runtime_files', 'build_files', 'helper_files'):
        for name, expected in lock[group].items():
            if not re.fullmatch(r'[0-9a-f]{64}', expected) or digest(safe_file(root, name)) != expected:
                raise ValueError('R6 source mismatch: ' + name)
    if len(lock['runtime_files']) != 173 or lock['runtime_count'] != 173:
        raise ValueError('R6 runtime must contain exactly 173 files')
    spec = importlib.util.spec_from_file_location('verified_r6_stager', root / 'scripts/stage_docker_context.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    actual = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()
              and module.runtime_file(str(p.relative_to(root)))}
    if actual != set(lock['runtime_files']):
        raise ValueError('The selected R6 runtime file set changed')
    return module


def wheel_artifact(name, version, expected, folder):
    metadata_url = f'https://pypi.org/pypi/{urllib.parse.quote(name, safe="")}/{urllib.parse.quote(version, safe="")}/json'
    meta = json.loads(read_public(metadata_url, 8 * 1024 * 1024))
    rows = [row for row in meta.get('urls', []) if row.get('packagetype') == 'bdist_wheel'
            and row.get('digests', {}).get('sha256') == expected]
    if len(rows) != 1:
        raise ValueError('Exactly one wheel with the original lock hash is required: ' + name)
    row = rows[0]
    filename = row['filename']
    if Path(filename).name != filename or not filename.endswith('.whl'):
        raise ValueError('Unsafe wheel filename')
    return fetch_checked(row['url'], expected, folder / filename, row['size'])


def prepare(root, output, lock):
    stager = verify_source(root, lock)
    root = root.resolve(strict=True)
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError('Choose a fresh output directory: ' + str(output))
    output.mkdir(parents=True)
    wheels = output / 'wheels'; wheels.mkdir()
    debs = output / 'security-debs'; debs.mkdir()
    requirements = []
    for line in (root / 'docker-requirements-runtime.lock').read_text().splitlines():
        if not line.strip():
            continue
        m = REQUIREMENT.fullmatch(line)
        if not m:
            raise ValueError('Unexpected runtime lock syntax')
        requirements.append(m.groups())
    if len(requirements) != 4:
        raise ValueError('Expected the four original locked runtime wheels')
    security = json.loads((root / 'docker-debian-security.lock.json').read_text())
    if security['repository'] != 'https://deb.debian.org/debian-security/' or security['architecture'] != 'amd64':
        raise ValueError('Unexpected original Debian source or architecture')
    jobs = []
    with ThreadPoolExecutor(max_workers=4) as executor:
        for name, version, expected in requirements:
            jobs.append(executor.submit(wheel_artifact, name, version, expected, wheels))
        for package in security['packages']:
            rel = PurePosixPath(package['filename'])
            if rel.is_absolute() or '..' in rel.parts or not str(rel).endswith('.deb'):
                raise ValueError('Unsafe pinned Debian filename')
            url = urllib.parse.urljoin(security['repository'], str(rel))
            jobs.append(executor.submit(fetch_checked, url, package['sha256'], debs / rel.name, package['size']))
        downloads = [job.result() for job in jobs]
    sha_lines = [f"{package['sha256']}  {PurePosixPath(package['filename']).name}\n" for package in security['packages']]
    (debs / 'SHA256SUMS').write_text(''.join(sha_lines), encoding='ascii')
    manifest = output / 'source-manifest.json'
    manifest.write_text(json.dumps({**lock['runtime_files'], **lock['build_files']}, sort_keys=True, indent=2) + '\n')
    context = output / 'context'
    count = stager.stage_context(root, manifest, wheels, context)
    if count != 173:
        raise ValueError('Staging did not preserve the 173-file runtime')
    (context / 'security-debs').mkdir()
    for path in debs.iterdir():
        copyfile(path, context / 'security-debs' / path.name)
    staged = json.loads((context / 'runtime-source.json').read_text())['files']
    if staged != lock['runtime_files']:
        raise ValueError('Staged runtime differs from the original R6 lock')
    receipt = {
        'schema': 'cloudpath-docker-preparation-v1', 'status': 'READY_FOR_NEW_BUILD',
        'created_at_utc': datetime.now(timezone.utc).isoformat(),
        'artifact_kind': 'NEW_BUILD_FROM_UNCHANGED_R6_SOURCE',
        'reuses_historical_image': False, 'runtime_files': count,
        'source_baseline': lock['r6_baseline_commit'], 'platform': lock['platform'],
        'base_image': lock['base_image'], 'target_image': lock['image'],
        'source_lock_sha256': digest(LOCK), 'downloads': downloads,
        'independent_os_acceptance_completed': False, 'debts_006_017': 'OPEN',
    }
    (output / 'preparation-receipt.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=HERE.parent)
    parser.add_argument('--output', type=Path, default=HERE.parent / 'dist/docker-build')
    parser.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    lock = json.loads(LOCK.read_text())
    if args.verify_only:
        verify_source(args.source, lock)
        print('R6_SOURCE_VERIFIED runtime_files=173 build_files=4 helpers=2')
    else:
        result = prepare(args.source, args.output, lock)
        print(json.dumps({k: result[k] for k in ('status', 'artifact_kind', 'runtime_files', 'target_image')}, indent=2))


if __name__ == '__main__':
    main()
