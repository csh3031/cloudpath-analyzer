"""Test the Docker profile and its managed-file allowlist."""
from hashlib import sha256
import json
from pathlib import Path

import pytest
import yaml

from scripts.stage_docker_context import SAMPLE, SUPPORT, stage_context


def inputs(tmp_path):
    root = tmp_path / 'source'
    wheels = tmp_path / 'wheels'
    wheels.mkdir()
    wheel = b'locally pinned test wheel'
    (wheels / 'example.whl').write_bytes(wheel)
    values = {
        **{name: b'test' for name in SUPPORT},
        'docker-requirements-runtime.lock': f'example==1 --hash=sha256:{sha256(wheel).hexdigest()}\n'.encode(),
        SAMPLE: b'sample',
        'backend/__init__.py': b'',
        'frontend/static/topology_viewer.html': b'view',
        'scripts/serve_cloudpath.py': b'application',
        'backend/backup.py.bak': b'backup',
        'tests/test_extra.py': b'test',
        '.aws/credentials': b'synthetic marker',
    }
    for name, value in values.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)
    manifest = tmp_path / 'manifest.json'
    manifest.write_text(json.dumps({name: sha256(value).hexdigest() for name, value in values.items()}))
    return root, manifest, wheels, tmp_path / 'context'


def test_context_has_only_selected_managed_files(tmp_path):
    root, manifest, wheels, context = inputs(tmp_path)
    assert stage_context(root, manifest, wheels, context) == 4
    actual = {str(path.relative_to(context / 'app')) for path in (context / 'app').rglob('*') if path.is_file()}
    assert actual == {SAMPLE, 'backend/__init__.py', 'frontend/static/topology_viewer.html',
                      'scripts/serve_cloudpath.py'}
    assert (context / 'app/scripts').stat().st_mode & 0o777 == 0o755
    assert (context / 'app/scripts/serve_cloudpath.py').stat().st_mode & 0o777 == 0o644
    record = json.loads((context / 'runtime-source.json').read_bytes())
    assert record['source_manifest_sha256'] == sha256(manifest.read_bytes()).hexdigest()


@pytest.mark.parametrize('change', ['source', 'wheel', 'symlink'])
def test_context_rejects_changed_inputs(tmp_path, change):
    root, manifest, wheels, context = inputs(tmp_path)
    if change == 'source':
        (root / SAMPLE).write_text('modified sample')
    elif change == 'wheel':
        (wheels / 'example.whl').write_bytes(b'modified wheel')
    else:
        source = root / SAMPLE
        source.unlink()
        source.symlink_to(root / 'Dockerfile')
    with pytest.raises(ValueError):
        stage_context(root, manifest, wheels, context)
    assert not context.exists()


def test_compose_defaults_to_dedicated_offline_profile():
    service = yaml.safe_load(Path('compose.yaml').read_bytes())['services']['analyzer']
    assert service['network_mode'] == 'none' and 'ports' not in service
    assert service['pull_policy'] == 'never'
    assert service['user'] == '10001:10001'
    assert service['read_only'] and service['cap_drop'] == ['ALL']
    assert service['security_opt'] == ['no-new-privileges:true']
    assert service['pids_limit'] == 64 and service['mem_limit'] == '256m' and service['cpus'] == 1.0
    assert not {'privileged', 'volumes', 'devices', 'pid'} & service.keys()
