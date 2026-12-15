#!/usr/bin/env python3
"""Verify anonymous digest pull and the actual public launcher on this CI host.

Uses a new empty Docker config; never reads the publishing login configuration.
Docker's local layer cache can be reused. This is not an independent-host or
operating-system security acceptance, nor an empty-cache installation claim.
"""
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPConnection
import errno
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import socket
import stat
import subprocess
import tempfile
import time
import zipfile

ROOT=Path(__file__).resolve().parents[1]
REPOSITORY='csh3031/cloudpath-analyzer'
IMAGE=REPOSITORY+':v1.0.0-rc.6'
PROJECT='cloudpath-r6-public'
PORT=18080
EXPECTED_FILES={'compose.release.yaml','START_DOCKER.cmd','STOP_DOCKER.cmd',
    'START_DOCKER.sh','STOP_DOCKER.sh','DOCKER_README_KO.md',
    'tools/run_docker_release.py','tools/docker-release-source.lock.json',
    'tools/docker-image.lock.json','scripts/docker_loopback.py','SHA256SUMS'}


def extract_launcher(archive_path, destination):
    if archive_path.stat().st_size>8*1024*1024:
        raise ValueError('Launcher ZIP is too large')
    seen=set(); total=0
    with zipfile.ZipFile(archive_path) as archive:
        if len(archive.infolist())>64:
            raise ValueError('Invalid launcher ZIP')
        for item in archive.infolist():
            path=PurePosixPath(item.filename)
            if (path.is_absolute() or '..' in path.parts or '\\' in item.filename
                    or not path.parts or path.parts[0]!='CloudPath-Docker-RC6'
                    or stat.S_IFMT(item.external_attr>>16)==stat.S_IFLNK):
                raise ValueError('Unsafe launcher member')
            if item.is_dir():
                continue
            relative='/'.join(path.parts[1:])
            if relative not in EXPECTED_FILES or relative in seen:
                raise ValueError('Unexpected or duplicate launcher member')
            seen.add(relative); total+=item.file_size
            if total>8*1024*1024:
                raise ValueError('Expanded launcher exceeds limit')
            target=destination.joinpath(*path.parts)
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(archive.read(item))
    if seen!=EXPECTED_FILES:
        raise ValueError('Launcher is incomplete')
    return destination/'CloudPath-Docker-RC6'


def run(command, env, *, cwd=None, timeout=120):
    return subprocess.run(command,env=env,cwd=cwd,check=True,capture_output=True,
                          text=True,timeout=timeout)


def get(path):
    connection=HTTPConnection('127.0.0.1',PORT,timeout=4)
    try:
        connection.request('GET',path,headers={'Host':f'127.0.0.1:{PORT}'})
        response=connection.getresponse()
        raw=response.read(8*1024*1024+1)
        if len(raw)>8*1024*1024:
            raise ValueError('Loopback response exceeds limit')
        return response.status,raw
    finally:
        connection.close()


def wait_ready(process):
    deadline=time.monotonic()+75
    while time.monotonic()<deadline:
        if process.poll() is not None:
            raise RuntimeError('Public launcher exited before readiness')
        try:
            status,raw=get('/')
            if status==200 and b'<svg' in raw:
                status,raw=get('/api/context')
                context=json.loads(raw)
                if (status==200 and isinstance(context,dict)
                        and isinstance(context.get('input_identity'),str)
                        and isinstance(context.get('endpoints'),list)
                        and len(context['endpoints'])>0):
                    return {'topology_http':200,'context_http':200,
                            'endpoint_count':len(context['endpoints']),
                            'input_identity':context['input_identity']}
        except (OSError,TimeoutError,json.JSONDecodeError):
            pass
        time.sleep(.5)
    raise RuntimeError('Public launcher did not become ready on loopback')


def main():
    folder=ROOT/'dist/docker-build';folder.mkdir(parents=True,exist_ok=True)
    receipt=folder/'public-install-receipt.json'
    report={'schema':'cloudpath-public-docker-install-v1','status':'FAIL',
        'scope':'ANONYMOUS_DIGEST_PULL_AND_EXTRACTED_PUBLIC_LAUNCHER_ON_BUILD_HOST',
        'existing_docker_login_config_read':False,'empty_docker_config':True,
        'local_layer_cache_may_be_reused':True,'fresh_independent_host':False,
        'independent_os_acceptance_completed':False,'product_runtime_changed':False,
        'emergency_process_cleanup_used':False,
        'checks':[]}
    try:
        publication=json.loads((folder/'publication-receipt.json').read_text())
        digest=publication.get('manifest_digest','')
        expected_id=publication.get('image_config_id','')
        if (publication.get('status')!='PUBLISHED_AND_ANONYMOUSLY_VERIFIED'
                or publication.get('image')!=IMAGE
                or not re.fullmatch(r'sha256:[0-9a-f]{64}',digest)
                or not re.fullmatch(r'sha256:[0-9a-f]{64}',expected_id)):
            raise ValueError('A verified publication receipt for the fixed image is required')
        reference=REPOSITORY+'@'+digest
        archive=ROOT/'dist/cloudpath-r6-docker-launcher.zip'
        report.update(image=IMAGE,reference=reference,image_config_id=expected_id,
                      launcher_zip_sha256=sha256(archive.read_bytes()).hexdigest())
        with tempfile.TemporaryDirectory(prefix='cloudpath-public-install-') as temporary:
            temp=Path(temporary);config=temp/'docker-config';config.mkdir()
            env={'PATH':os.environ.get('PATH',os.defpath),'LANG':'C.UTF-8','LC_ALL':'C.UTF-8',
                 'DOCKER_CONFIG':str(config),'CLOUDPATH_PORT':str(PORT),
                 'PYTHONDONTWRITEBYTECODE':'1','PYTHONOPTIMIZE':'0'}
            bundle=extract_launcher(archive,temp/'unpacked')
            image_lock=json.loads((bundle/'tools/docker-image.lock.json').read_text())
            if (image_lock.get('reference')!=reference
                    or image_lock.get('new_build_image_config_id')!=expected_id):
                raise ValueError('Public launcher does not name the published image')
            report['checks'].append({'check':'fresh_safe_launcher_extraction','status':'PASS'})
            docker=['docker','--config',str(config)]
            pulled=run([*docker,'pull','--platform','linux/amd64',reference],env,timeout=300)
            inspected,=json.loads(run([*docker,'image','inspect',reference],env).stdout)
            if (inspected['Id']!=expected_id or inspected['Os']!='linux'
                    or inspected['Architecture']!='amd64'
                    or reference not in inspected.get('RepoDigests',[])):
                raise ValueError('Anonymously pulled image differs from the publication receipt')
            report['checks'].append({'check':'anonymous_digest_pull','status':'PASS',
                'image_config_id':inspected['Id'],
                'output_sha256':sha256((pulled.stdout+pulled.stderr).encode()).hexdigest()})
            compose=[*docker,'compose','-p',PROJECT,'-f',str(bundle/'compose.release.yaml')]
            if run([*compose,'ps','-aq'],env).stdout.strip():
                raise ValueError('Refusing to interfere with an existing launcher project')
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
                probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                probe.bind(('127.0.0.1',PORT))
            process=None
            try:
                with (folder/'public-install-launcher.log').open('w') as log:
                    process=subprocess.Popen(['sh','START_DOCKER.sh','--offline'],cwd=bundle,
                        env=env,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
                    observations=wait_ready(process)
                    cid=run([*compose,'ps','-q','analyzer'],env).stdout.strip()
                    container,=json.loads(run([*docker,'inspect',cid],env).stdout)
                    if (container['Image']!=expected_id or container['Config']['Image']!=reference
                            or container['HostConfig']['NetworkMode']!='none'):
                        raise ValueError('Launcher did not run the pulled immutable image with network none')
                    report['checks'].append({'check':'extracted_start_offline_and_loopback','status':'PASS',
                        'container_image_id':container['Image'],**observations})
            finally:
                if process is not None:
                    try:
                        run(['sh','STOP_DOCKER.sh'],env,cwd=bundle,timeout=120)
                        if run([*compose,'ps','-aq'],env).stdout.strip():
                            raise ValueError('Public launcher containers were not removed')
                        exit_code=process.wait(timeout=15)
                        if exit_code!=0:
                            raise ValueError('START did not exit normally after STOP')
                        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
                            probe.settimeout(2)
                            result=probe.connect_ex(('127.0.0.1',PORT))
                        if result!=errno.ECONNREFUSED:
                            raise ValueError('Loopback listener did not close after STOP')
                        report['checks'].append({'check':'extracted_stop_and_launcher_exit','status':'PASS',
                            'start_exit_code':exit_code,'remaining_containers':0,'loopback_port_closed':True})
                    finally:
                        if process.poll() is None:
                            report['emergency_process_cleanup_used']=True
                            os.killpg(process.pid,signal.SIGTERM)
                            try:process.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=5)
            report['status']='PASS'
    except Exception as exc:
        report['error_type']=type(exc).__name__
        report['error']=str(exc)[:1000]
    finally:
        report['created_at_utc']=datetime.now(timezone.utc).isoformat()
        report['check_count']=len(report['checks'])
        receipt.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(report,indent=2))
    if report['status']!='PASS':raise SystemExit(1)


if __name__=='__main__':main()
