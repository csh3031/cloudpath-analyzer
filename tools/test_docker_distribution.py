"""Focused failure tests for public download integrity and the fixed-source gate."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('prepare',HERE/'prepare_docker_release.py')
prepare=importlib.util.module_from_spec(spec);spec.loader.exec_module(prepare)
spec2=importlib.util.spec_from_file_location('launcher',HERE/'run_docker_release.py')
launcher=importlib.util.module_from_spec(spec2);spec2.loader.exec_module(launcher)


class Boundaries(unittest.TestCase):
    def test_nonpublic_http_and_embedded_auth_rejected(self):
        for url in ['http://pypi.org/pkg','https://example.com/pkg','https://user:pass@pypi.org/pkg','https://pypi.org:8443/pkg']:
            with self.subTest(url=url),self.assertRaises(ValueError):prepare.public_url(url)

    def test_changed_download_not_written(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'artifact.whl'
            with patch.object(prepare,'read_public',return_value=b'changed'):
                with self.assertRaises(ValueError):prepare.fetch_checked('https://files.pythonhosted.org/a',sha256(b'original').hexdigest(),target)
            self.assertFalse(target.exists())

    def test_wrong_size_not_written(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'artifact.deb'
            with patch.object(prepare,'read_public',return_value=b'original'):
                with self.assertRaises(ValueError):prepare.fetch_checked('https://deb.debian.org/a',sha256(b'original').hexdigest(),target,1)
            self.assertFalse(target.exists())

    def test_verified_bytes_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'artifact.whl'
            with patch.object(prepare,'read_public',return_value=b'original'):
                result=prepare.fetch_checked('https://files.pythonhosted.org/a',sha256(b'original').hexdigest(),target,8)
            self.assertEqual(target.read_bytes(),b'original')
            self.assertEqual(result['sha256'],sha256(b'original').hexdigest())

    def test_changed_source_rejected_before_staging(self):
        lock=json.loads((HERE/'docker-release-source.lock.json').read_text())
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            first=next(iter(lock['runtime_files']))
            path=root/first;path.parent.mkdir(parents=True);path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'R6 source mismatch'):
                prepare.verify_source(root,lock)

    def test_path_escape_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):prepare.safe_file(Path(folder),'../outside')

    def launcher_fixture(self, root, reference=None):
        (root/'tools').mkdir();(root/'scripts').mkdir()
        files={'compose.release.yaml':b'network_mode: none\n',
               'scripts/docker_loopback.py':b'fixture relay',
               'tools/run_docker_release.py':b'fixture launcher',
               'tools/docker-release-source.lock.json':b'{}'}
        reference=reference or 'csh3031/cloudpath-analyzer@sha256:'+'a'*64
        files['tools/docker-image.lock.json']=json.dumps({'schema':'cloudpath-public-docker-image-v1',
            'reference':reference,'compose_sha256':sha256(files['compose.release.yaml']).hexdigest()}).encode()
        for name,raw in files.items():(root/name).write_bytes(raw)
        (root/'SHA256SUMS').write_text(''.join(sha256(raw).hexdigest()+'  '+name+'\n' for name,raw in files.items()))

    def test_launcher_accepts_immutable_digest_with_verified_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);self.launcher_fixture(root)
            with patch.object(launcher,'ROOT',root),patch.object(launcher.sys,'platform','linux'):
                self.assertEqual(launcher.verify_bundle(),'csh3031/cloudpath-analyzer@sha256:'+'a'*64)

    def test_launcher_rejects_modified_compose_before_docker(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);self.launcher_fixture(root)
            (root/'compose.release.yaml').write_text('network_mode: host\n')
            with patch.object(launcher,'ROOT',root),patch.object(launcher.sys,'platform','linux'),self.assertRaises(ValueError):
                launcher.verify_bundle()

    def test_launcher_rejects_mutable_reference(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);self.launcher_fixture(root,'csh3031/cloudpath-analyzer:v1.0.0-rc.6')
            with patch.object(launcher,'ROOT',root),patch.object(launcher.sys,'platform','linux'),self.assertRaises(ValueError):
                launcher.verify_bundle()

    def test_native_windows_relay_is_not_advertised_as_supported(self):
        with patch.object(launcher.sys,'platform','win32'),self.assertRaisesRegex(ValueError,'Linux or WSL'):
            launcher.verify_bundle()


if __name__=='__main__':unittest.main()
