"""Create an offline build context from verified managed files and pinned wheels."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path, PurePosixPath
import re
from shutil import copyfile
from tempfile import TemporaryDirectory


SUPPORT = {
    'Dockerfile': 'Dockerfile',
    '.dockerignore': '.dockerignore',
    'docker-requirements-runtime.lock': 'requirements-runtime.lock',
}
SECURITY_LOCK = 'docker-debian-security.lock.json'
SAMPLE = 'samples/terraform/session_demo.tf'
SHA256 = re.compile(r'[0-9a-f]{64}')


def digest(path):
    with path.open('rb') as source:
        return file_digest(source, 'sha256').hexdigest()


def runtime_file(name):
    return (
        name == SAMPLE
        or name.startswith('backend/') and name.endswith('.py')
        or name.startswith('frontend/static/') and name.endswith('.html')
        or name in ('scripts/serve_cloudpath.py', 'scripts/phase8_local_performance.py')
    )


def verified_file(root, name, expected):
    relative = PurePosixPath(name)
    if relative.is_absolute() or '..' in relative.parts or str(relative) != name:
        raise ValueError('Invalid managed path')
    path = root / name
    if (path.resolve(strict=True) != path or not path.is_file()
            or not SHA256.fullmatch(expected) or digest(path) != expected):
        raise ValueError(f'Managed file mismatch: {name}')
    return path


def stage_context(root, manifest, wheels, destination):
    root = root.resolve(strict=True)
    raw_manifest = manifest.read_bytes()
    source = json.loads(raw_manifest)
    selected = {name: value for name, value in source.items() if runtime_file(name)}
    if not {SAMPLE, 'backend/__init__.py', 'scripts/serve_cloudpath.py',
            'frontend/static/topology_viewer.html'} <= selected.keys():
        raise ValueError('Required managed runtime files are missing')
    support = dict(SUPPORT)
    if SECURITY_LOCK in source:
        support[SECURITY_LOCK] = 'debian-security.lock.json'
    scripts = {name: verified_file(root, name, source[name]) for name in support}
    lock = scripts['docker-requirements-runtime.lock'].read_text(encoding='utf-8')
    expected_wheels = set(re.findall(r'--hash=sha256:([0-9a-f]{64})', lock))
    allowed = {}
    for candidate in sorted(wheels.glob('*.whl')):
        if candidate.is_symlink() or not candidate.is_file():
            raise ValueError('Wheel must be a regular file')
        checksum = digest(candidate)
        if checksum not in expected_wheels or checksum in allowed:
            raise ValueError('Wheel inventory differs from the runtime lock')
        allowed[checksum] = candidate
    if not expected_wheels or set(allowed) != expected_wheels:
        raise ValueError('Required pinned wheels are missing')

    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    with TemporaryDirectory(prefix='.cloudpath-context-', dir=destination.parent) as location:
        temporary = Path(location) / 'context'
        temporary.mkdir()
        for name, output in support.items():
            copyfile(scripts[name], temporary / output)
        for name, checksum in selected.items():
            output = temporary / 'app' / name
            output.parent.mkdir(parents=True, exist_ok=True)
            copyfile(verified_file(root, name, checksum), output)
            if digest(output) != checksum:
                raise ValueError(f'Staged source mismatch: {name}')
        (temporary / 'wheels').mkdir()
        for checksum, wheel in allowed.items():
            output = temporary / 'wheels' / wheel.name
            copyfile(wheel, output)
            if digest(output) != checksum:
                raise ValueError(f'Staged wheel mismatch: {wheel.name}')
        (temporary / 'runtime-source.json').write_text(json.dumps({
            'source_manifest_sha256': sha256(raw_manifest).hexdigest(),
            'files': selected,
            'build_inputs': {output: source[name] for name, output in support.items()},
            'wheels': {wheel.name: checksum for checksum, wheel in allowed.items()},
        }, sort_keys=True, indent=2) + '\n', encoding='utf-8')
        # Normalize staged modes so the image can read files as its non-root user.
        for path in temporary.rglob('*'):
            path.chmod(0o755 if path.is_dir() else 0o644)
        temporary.rename(destination)
    return len(selected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('project', 'manifest', 'wheels', 'destination'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    print(stage_context(args.project, args.manifest, args.wheels, args.destination))


if __name__ == '__main__':
    main()
