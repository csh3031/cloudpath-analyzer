#!/usr/bin/env python3
"""Start/stop the fixed public Analyzer image and the original host loopback relay."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PROJECT = 'cloudpath-r6-public'
REPOSITORY = 'csh3031/cloudpath-analyzer'


def command(*args, **kwargs):
    return subprocess.run(list(args), check=True, cwd=ROOT, **kwargs)


def verify_bundle():
    if not sys.platform.startswith('linux'):
        raise ValueError('Run the original pipe relay on Linux or WSL; use START_DOCKER.cmd to enter WSL on Windows')
    manifest = ROOT / 'SHA256SUMS'
    image_lock = ROOT / 'tools/docker-image.lock.json'
    if not manifest.is_file() or not image_lock.is_file():
        raise ValueError('Use the published Docker launcher ZIP with its verified image digest and SHA256SUMS')
    entries = {}
    for row in manifest.read_text(encoding='ascii').splitlines():
        expected, separator, name = row.partition('  ')
        path = ROOT / name
        if (not separator or not re.fullmatch(r'[0-9a-f]{64}', expected) or name in entries
                or Path(name).is_absolute() or '..' in Path(name).parts
                or not path.is_file() or path.is_symlink() or path.resolve() != path
                or sha256(path.read_bytes()).hexdigest() != expected):
            raise ValueError('Docker launcher bundle integrity mismatch')
        entries[name] = expected
    required = {'compose.release.yaml','tools/docker-image.lock.json','scripts/docker_loopback.py',
                'tools/run_docker_release.py','tools/docker-release-source.lock.json'}
    if not required <= entries.keys():
        raise ValueError('The launcher integrity manifest is incomplete')
    release = json.loads(image_lock.read_text())
    reference = release.get('reference','')
    if (release.get('schema') != 'cloudpath-public-docker-image-v1'
            or not re.fullmatch(re.escape(REPOSITORY)+r'@sha256:[0-9a-f]{64}', reference)
            or release.get('compose_sha256') != entries['compose.release.yaml']):
        raise ValueError('A verified immutable image reference and matching Compose file are required')
    return reference


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('start', 'stop'))
    parser.add_argument('--offline', action='store_true', help='Use the fixed image already present locally')
    args = parser.parse_args()
    compose = ROOT / 'compose.release.yaml'
    base = ['docker', 'compose', '-p', PROJECT, '-f', str(compose)]
    if args.action == 'stop':
        command(*base, 'down')
        return
    image = verify_bundle()
    lock = json.loads((ROOT / 'tools/docker-release-source.lock.json').read_text())
    relay = ROOT / 'scripts/docker_loopback.py'
    if sha256(relay.read_bytes()).hexdigest() != lock['helper_files']['scripts/docker_loopback.py']:
        raise ValueError('The original R6 loopback relay was modified')
    command('docker', 'version', stdout=subprocess.DEVNULL)
    if not args.offline:
        print('[PREPARE] Downloading the fixed public Docker image...', flush=True)
        command('docker', 'pull', '--platform', 'linux/amd64', image)
    command(*base, 'up', '-d', '--pull', 'never', '--no-build')
    print('[START] Opening the local relay. Keep this window open. Ctrl+C stops the app.', flush=True)
    try:
        command(sys.executable, '-B', str(relay), '--compose', str(compose), '--project', PROJECT)
    except KeyboardInterrupt:
        pass
    finally:
        command(*base, 'down')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print('[ERROR]', str(exc), file=sys.stderr)
        raise SystemExit(1)
