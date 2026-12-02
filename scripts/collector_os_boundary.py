"""Offline systemd boundary pilot. Fixed synthetic workload; never AWS or live admission.
The operator invokes the probe explicitly. The Analyzer must never invoke sudo or this module.
"""
import errno
import json
import os
import re
import select
import socket
import subprocess
import tempfile
import uuid
from pathlib import Path

MARKER = 'cloudpath-public-synthetic-canary-v1'
UNIT_PATTERN = re.compile(r'cloudpath-offline-[a-f0-9]{32}\.service\Z')
WORKER = r'''
import errno,json,os,socket,sys,time
from pathlib import Path
unit, fixture = sys.argv[1:]
credential = Path(os.environ['CREDENTIALS_DIRECTORY']) / 'cp-canary'
status = dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
def denied_family(family):
    try:
        with socket.socket(family, socket.SOCK_STREAM): pass
        return False
    except OSError as e:
        return e.errno in (errno.EAFNOSUPPORT,errno.EPERM,errno.EACCES)
try:
    with open(fixture,'rb') as stream: stream.read(64)
    home_denied=False
except (PermissionError,FileNotFoundError): home_denied=True
result={'uid':os.geteuid(),'pid':os.getpid(),'credential_ok':credential.read_bytes()==b'cloudpath-public-synthetic-canary-v1','credential_path':str(credential),'home_denied':home_denied,'ipv4_denied':denied_family(socket.AF_INET),'ipv6_denied':denied_family(socket.AF_INET6),'netns':os.stat('/proc/self/ns/net').st_ino,'no_new_privs':status['NoNewPrivs'].strip()=='1','caps_zero':int(status['CapEff'],16)==0,'seccomp':status['Seccomp'].strip()=='2'}
print(json.dumps(result),flush=True)
time.sleep(8)
'''


def command(unit, fixture):
    if not UNIT_PATTERN.fullmatch(unit):
        raise ValueError('invalid transient unit name')
    # No shell, user commands, real credential sources, or caller-provided systemd properties.
    return ['/usr/bin/sudo','-k','--','/usr/bin/systemd-run','--quiet','--wait','--pipe','--collect',f'--unit={unit}',
            *['--property='+p for p in ('DynamicUser=yes','PrivateNetwork=yes','ProtectHome=yes','ProtectSystem=strict','PrivateTmp=yes','NoNewPrivileges=yes','CapabilityBoundingSet=','RestrictAddressFamilies=AF_UNIX','KillMode=control-group','RuntimeMaxSec=25s','TimeoutStopSec=3s','UMask=0077','WorkingDirectory=/','SetCredential=cp-canary:'+MARKER)],
            '/usr/bin/python3','-I','-S','-B','-c',WORKER,unit,str(fixture)]


def validate(worker, uid, netns, unit, observed, host_credential_denied, host_control):
    fields={'uid','pid','credential_ok','credential_path','home_denied','ipv4_denied','ipv6_denied','netns','no_new_privs','caps_zero','seccomp'}
    if type(worker) is not dict or set(worker)!=fields: return False
    if any(type(worker[k]) is not int or worker[k]<=0 for k in ('uid','pid','netns')): return False
    if not UNIT_PATTERN.fullmatch(unit): return False
    if worker['uid']==uid or worker['netns']==netns: return False
    if worker['credential_path']!=f'/run/credentials/{unit}/cp-canary': return False
    if not all(worker[k] is True for k in fields-{'uid','pid','netns','credential_path'}): return False
    expected={'MainPID':str(worker['pid']),'DynamicUser':'yes','PrivateNetwork':'yes','ProtectHome':'yes','NoNewPrivileges':'yes','KillMode':'control-group','ActiveState':'active'}
    return observed==expected and host_credential_denied is True and host_control is True


def probe():
    result={'schema':'cloudpath-h2f5an-offline-os-boundary-v1','status':'NOT_VERIFIED','actual_aws':'NOT_PERFORMED','actual_credentials':'NOT_PERFORMED','trusted_job_approval':'NOT_PERFORMED','live_admission':'DENIED','release_approval':'PENDING','checks':{}}
    if os.geteuid()==0 or not Path('/run/systemd/system').is_dir():
        result['reason']='NONROOT_SYSTEMD_REQUIRED'; return result
    if not os.isatty(0):
        result['reason']='INTERACTIVE_OPERATOR_REQUIRED'; return result
    unit='cloudpath-offline-'+uuid.uuid4().hex+'.service'
    proc=None
    try:
        with tempfile.TemporaryDirectory(prefix='.cp-offline-probe-',dir=Path.home()) as d:
            fixture=Path(d)/'public-canary'; fixture.write_text(MARKER); fixture.chmod(0o644)
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM), socket.socket(socket.AF_INET6,socket.SOCK_STREAM):
                control=fixture.read_text()==MARKER
            netns=os.stat('/proc/self/ns/net').st_ino
            # sudo -k ignores cached authorization for this command. It is not a production approval mechanism.
            # No stdin is forwarded to the synthetic service; sudo uses the operator's terminal.
            proc=subprocess.Popen(command(unit,fixture),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=None,env={'PATH':'/usr/bin:/bin','LANG':'C'},close_fds=True)
            if not select.select([proc.stdout],[],[],90)[0]: raise RuntimeError('OPERATOR_OR_SERVICE_TIMEOUT')
            line=proc.stdout.readline(8193)
            if len(line)>8192: raise RuntimeError('OUTPUT_LIMIT')
            worker=json.loads(line)
            expected_path=f'/run/credentials/{unit}/cp-canary'
            host_denied=False
            try:
                with open(expected_path,'rb') as f: f.read(64)
            except (PermissionError,FileNotFoundError): host_denied=True
            keys=('MainPID','DynamicUser','PrivateNetwork','ProtectHome','NoNewPrivileges','KillMode','ActiveState')
            out=subprocess.run(['/usr/bin/systemctl','show',unit,*[f'--property={k}' for k in keys]],capture_output=True,text=True,timeout=4,check=True,env={'PATH':'/usr/bin:/bin','LANG':'C'})
            observed=dict(line.split('=',1) for line in out.stdout.splitlines())
            valid=validate(worker,os.geteuid(),netns,unit,observed,host_denied,control)
            rest,_=proc.communicate(timeout=30)
            result['checks']={'distinct_uid':type(worker.get('uid')) is int and worker['uid']!=os.geteuid(),'distinct_network_namespace':worker.get('netns')!=netns,'synthetic_credential_read_in_service':worker.get('credential_ok') is True,'synthetic_credential_inaccessible_to_caller':host_denied,'caller_positive_control':control,'service_home_inaccessible':worker.get('home_denied') is True,'ipv4_socket_denied':worker.get('ipv4_denied') is True,'ipv6_socket_denied':worker.get('ipv6_denied') is True,'systemd_properties_and_worker_valid':valid,'service_exit_zero':proc.returncode==0 and not rest}
            if valid and result['checks']['service_exit_zero']:
                result['status']='OFFLINE_OS_BOUNDARY_PARTIAL_PASS'
            else: result['reason']='BOUNDARY_OR_EXIT_NOT_VERIFIED'
    except Exception as e:
        result['reason']=type(e).__name__  # no raw process output, environment, or credentials
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()
            # systemd RuntimeMaxSec bounds the service even if its client exits; independent process-tree cleanup is still open.
    return result
