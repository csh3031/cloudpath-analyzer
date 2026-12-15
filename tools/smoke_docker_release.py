#!/usr/bin/env python3
"""Focused acceptance of a NEW Docker build; never claims historical-image reuse or full OS attestation."""
import argparse
from base64 import b64encode
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
PROJECT = 'cloudpath-r6-public'
PORT = 18080
PYTHON = '/opt/cloudpath-env/bin/python'
FLAGS = ('complete_config', 'complete_nacl_config', 'complete_routing_config',
         'assume_direct_private', 'assume_tracked_response', 'assume_unmodified_default_nacl')


def tmpfs_size(options):
    fields = dict(part.split('=',1) for part in options.split(',') if '=' in part)
    match = re.fullmatch(r'(\d+)([kKmMgG]?)', fields.get('size',''))
    if not match:
        raise ValueError('Unrecognized tmpfs size')
    return int(match[1]) * {'':1,'k':1024,'m':1024**2,'g':1024**3}[match[2].lower()]


def run(*args, **kw):
    return subprocess.run(list(args), check=True, capture_output=True, text=True, timeout=90, cwd=ROOT, **kw)


def request(method, path, body=None, context=None, bad_host=False):
    connection = HTTPConnection('127.0.0.1', PORT, timeout=20)
    headers = {'Host': 'invalid.example' if bad_host else f'127.0.0.1:{PORT}'}
    raw = None if body is None else json.dumps(body).encode()
    if raw is not None:
        headers['Content-Type'] = 'application/json'
    if context is not None:
        headers['Origin'] = f'http://127.0.0.1:{PORT}'
        headers['X-CloudPath-Token'] = context['token']
    try:
        connection.request(method, path, raw, headers)
        response = connection.getresponse(); data = response.read()
        result = json.loads(data) if response.getheader('Content-Type', '').startswith('application/json') else data
        return response.status, result
    finally:
        connection.close()


def wait_ready(relay):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if relay.poll() is not None:
            raise RuntimeError('The original loopback relay exited before readiness')
        try:
            status, data = request('GET', '/')
            if status == 200 and b'<svg' in data:
                return
        except (OSError, TimeoutError):
            pass
        time.sleep(0.5)
    raise RuntimeError('New image did not become ready through its original loopback relay')


def main():
    if sys.flags.optimize:
        raise RuntimeError('Smoke checks require Python assertions enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT/'dist/docker-build/smoke-receipt.json')
    args = parser.parse_args(); args.output.parent.mkdir(parents=True, exist_ok=True)
    lock = json.loads((ROOT/'tools/docker-release-source.lock.json').read_text())
    base = ['docker', 'compose', '-p', PROJECT, '-f', str(ROOT/'compose.release.yaml')]
    checks = []; relay = None
    report = {'schema': 'cloudpath-new-docker-smoke-v1', 'status': 'FAIL',
              'scope': 'NEW_LINUX_AMD64_BUILD_CONFIGURATION_AND_LOOPBACK_SMOKE',
              'reuses_historical_image': False, 'independent_os_acceptance_completed': False,
              'debts_006_017': 'OPEN', 'checks': checks}
    relay_log = args.output.parent/'relay-smoke.log'
    try:
        run(*base, 'up', '-d', '--pull', 'never', '--no-build')
        cid = run(*base, 'ps', '-q', 'analyzer').stdout.strip()
        container, = json.loads(run('docker', 'inspect', cid).stdout)
        host = container['HostConfig']
        assert host['NetworkMode'] == 'none'
        assert container['Config']['User'] == '10001:10001'
        assert host['ReadonlyRootfs'] and host['CapDrop'] == ['ALL']
        assert 'no-new-privileges:true' in host['SecurityOpt']
        assert not host['Privileged'] and not host['Binds'] and not host['PortBindings']
        assert not container['Mounts']
        assert host['Memory'] == 300*1024*1024 and host['NanoCpus'] == 1_000_000_000 and host['PidsLimit'] == 64
        assert '/tmp' in host['Tmpfs'] and {'nosuid','nodev','noexec'} <= set(host['Tmpfs']['/tmp'].split(','))
        assert tmpfs_size(host['Tmpfs']['/tmp']) == 32*1024*1024
        checks.append({'check': 'fixed_runtime_configuration', 'status': 'PASS', 'memory_bytes':host['Memory'], 'nano_cpus':host['NanoCpus'], 'pids':host['PidsLimit']})
        verify = """
import hashlib,importlib.metadata,json,pathlib,sys
expected=json.load(sys.stdin)
actual=json.loads(pathlib.Path('/usr/share/cloudpath/runtime-source.json').read_text())['files']
assert actual==expected and len(actual)==173
for name,digest in expected.items():
 assert hashlib.sha256((pathlib.Path('/app')/name).read_bytes()).hexdigest()==digest,name
versions={name:importlib.metadata.version(name) for name in ['lark','python-hcl2','regex','PyYAML']}
assert versions=={'lark':'1.3.1','python-hcl2':'8.2.0','regex':'2026.11.9','PyYAML':'6.0.4'},versions
assert sys.version_info[:2]==(3,12)
print(json.dumps({'runtime_files':len(actual),'dependencies':versions,'python':sys.version.split()[0]}))
"""
        runtime = json.loads(run('docker','exec','-i',cid,PYTHON,'-B','-c',verify,input=json.dumps(lock['runtime_files'])).stdout)
        checks.append({'check': 'original_runtime_and_dependencies', 'status':'PASS', **runtime})
        security = json.loads((ROOT/'docker-debian-security.lock.json').read_text())
        packages = {}
        for package in security['packages']:
            version = run('docker','exec',cid,'dpkg-query','-W','-f=${Version}',package['name']).stdout
            assert version == package['version'], (package['name'],version)
            packages[package['name']] = version
        checks.append({'check':'original_security_deb_versions','status':'PASS','packages':packages})
        with relay_log.open('w') as log:
            relay = subprocess.Popen([sys.executable,'-B',str(ROOT/'scripts/docker_loopback.py'),
                                      '--compose',str(ROOT/'compose.release.yaml'),'--project',PROJECT],
                                     cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
            wait_ready(relay)
            checks.append({'check':'topology_through_original_loopback_relay','status':'PASS','http':200})
            status,_ = request('GET','/api/context',bad_host=True);assert status==403
            status,_ = request('POST','/api/analyze',{});assert status==403
            checks.append({'check':'invalid_host_and_missing_origin_rejected','status':'PASS','http':403})
            status,context = request('GET','/api/context');assert status==200
            raw=(ROOT/'samples/terraform/session_demo.tf').read_bytes()
            upload={'input_identity':context['input_identity'],'files':[{'name':'session_demo.tf','content_base64':b64encode(raw).decode()}]}
            status,context=request('POST','/api/upload',upload,context);assert status==200
            assert [x['resource'] for x in context['endpoints']]==['aws_instance.a','aws_instance.b']
            checks.append({'check':'hcl_upload_worker','status':'PASS','http':200,'fixture_sha256':sha256(raw).hexdigest()})
            for destination,expected in [(443,'REACHABLE'),(5432,'BLOCKED')]:
                body={'source':0,'destination':1,'protocol':'tcp','source_port':49152,
                      'destination_port':destination,'input_identity':context['input_identity'],
                      **{flag:flag!='assume_unmodified_default_nacl' for flag in FLAGS}}
                status,result=request('POST','/api/analyze',body,context)
                assert status==200 and result['predicted_connectivity']==expected
                assert result['first_blocker_step']==(None if destination==443 else 'REQ04')
                checks.append({'check':'synthetic_static_trace','status':'PASS','port':destination,
                               'prediction':expected,'assumptions_explicit':True,'actual_packet_sent':False})
            old=context['input_identity']
            invalid={'input_identity':old,'files':[{'name':'invalid.json','content_base64':b64encode(b'{broken').decode()}]}
            status,_=request('POST','/api/upload',invalid,context);assert status==400
            status,context=request('GET','/api/context');assert status==200 and context['input_identity']==old
            checks.append({'check':'invalid_input_preserves_previous_state','status':'PASS'})
            run(*base,'restart','analyzer');wait_ready(relay)
            checks.append({'check':'restart_default_example','status':'PASS'})
        image = json.loads(run('docker','image','inspect',lock['image']).stdout)[0]
        report.update(status='PASS',image=lock['image'],image_id=image['Id'],
                      os=image['Os'],architecture=image['Architecture'],check_count=len(checks),
                      created_at_utc=datetime.now(timezone.utc).isoformat())
    finally:
        if relay is not None:
            relay.terminate()
            try:relay.wait(timeout=5)
            except subprocess.TimeoutExpired:relay.kill();relay.wait(timeout=5)
        try:run(*base,'down')
        finally:args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:report[k] for k in ('status','scope','check_count','image','image_id')},indent=2))


if __name__=='__main__':
    main()
