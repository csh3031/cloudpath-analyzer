"""Fixed offline approval-authority pilot; no live admission or AWS integration.

The system manager authorizes a transient, isolated service. The service's
private ledger binds an exact synthetic plan and persists single-use state
across worker processes for the lifetime of that unit, not across reboot.
"""
import hashlib
import json
import os
import re
import select
import subprocess
import sys
import time
import uuid
from pathlib import Path

TOKEN = re.compile(r'[a-f0-9]{32}\Z')
# The fixed code below is also executed independently in offline tests.
WORKER = r'''
import fcntl, hashlib, json, os, re, stat, subprocess, sys, tempfile, time
from pathlib import Path

STATES = {'READY','CONSUMED','REVOKED'}
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',',':'), ensure_ascii=True).encode('ascii')
def plan_digest(job):
    if type(job) is not str or not re.fullmatch('[a-f0-9]{32}',job): raise ValueError('invalid job')
    return hashlib.sha256(canonical({'job':job,'purpose':'OFFLINE_SYNTHETIC_APPROVAL_ONLY','dispatch':False})).hexdigest()
def safe_dir(root):
    s=root.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700: raise ValueError('unsafe directory')
def sync_dir(root):
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
def record(root,job,digest,action):
    safe_dir(root)
    if digest!=plan_digest(job) or action not in ('ISSUE','CONSUME','REVOKE'): return 'DENIED'
    lock=os.open(root/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(lock)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1: raise ValueError('unsafe lock')
        fcntl.flock(lock,fcntl.LOCK_EX)
        path=root/(job+'.json')
        try: fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        except FileNotFoundError: old=None
        else:
            with os.fdopen(fd,'rb') as f:
                s=os.fstat(f.fileno())
                if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1 or s.st_size>2048: raise ValueError('unsafe record')
                raw=f.read(2049)
            old=json.loads(raw)
            if type(old) is not dict or set(old)!={'job','digest','state'} or old['job']!=job or old['digest']!=digest or type(old['state']) is not str or old['state'] not in STATES or raw!=canonical(old): raise ValueError('invalid record')
        if action=='ISSUE':
            if old is not None: return 'DENIED'
            state='READY'
        else:
            if old is None or old['state']!='READY': return 'DENIED'
            state='CONSUMED' if action=='CONSUME' else 'REVOKED'
        fd,tmp=tempfile.mkstemp(prefix='.record-',dir=root)
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(canonical({'job':job,'digest':digest,'state':state})); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,path); sync_dir(root)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
        return state
    finally: os.close(lock)
def child_transition(root,job,digest,action):
    source=SOURCE if 'SOURCE' in globals() else sys.orig_argv[sys.orig_argv.index('-c')+1]
    result=subprocess.run([sys.executable,'-I','-S','-B','-c',source,'--child',str(root),job,digest,action],capture_output=True,text=True,timeout=5,check=True)
    if result.stderr or result.stdout not in ('CONSUMED\n','REVOKED\n','DENIED\n'): raise RuntimeError('child failed')
    return result.stdout.strip()

def run(root,job,other):
    d=plan_digest(job); od=plan_digest(other)
    checks={}
    checks['unapproved_denied']=record(root,job,d,'CONSUME')=='DENIED'
    checks['issued_exact_plan']=record(root,job,d,'ISSUE')=='READY'
    checks['wrong_digest_denied']=record(root,job,'0'*64,'CONSUME')=='DENIED'
    checks['duplicate_issue_denied']=record(root,job,d,'ISSUE')=='DENIED'
    checks['independent_child_consumed']=child_transition(root,job,d,'CONSUME')=='CONSUMED'
    checks['replay_denied']=child_transition(root,job,d,'CONSUME')=='DENIED'
    checks['consumed_not_reissued']=record(root,job,d,'ISSUE')=='DENIED'
    checks['revocation_persisted']=record(root,other,od,'ISSUE')=='READY' and child_transition(root,other,od,'REVOKE')=='REVOKED'
    checks['revoked_claim_denied']=child_transition(root,other,od,'CONSUME')=='DENIED'
    checks['revoked_not_reissued']=record(root,other,od,'ISSUE')=='DENIED'
    return checks
if __name__=='__main__':
    if len(sys.argv)==6 and sys.argv[1]=='--child':
        _,_,path,job,digest,action=sys.argv
        print(record(Path(path),job,digest,action)); sys.exit(0)
    job,other=sys.argv[1:]; root=Path('/run/cloudpath-approval-'+job)
    assert os.geteuid()!=0 and job!=other
    result={'uid':os.geteuid(),'pid':os.getpid(),'netns':os.stat('/proc/self/ns/net').st_ino,'checks':run(root,job,other)}
    print(json.dumps(result),flush=True); time.sleep(8)
'''
CHECKS = frozenset(('unapproved_denied','issued_exact_plan','wrong_digest_denied','duplicate_issue_denied','independent_child_consumed','replay_denied','consumed_not_reissued','revocation_persisted','revoked_claim_denied','revoked_not_reissued'))


def command(job, other):
    if any(type(x) is not str or not TOKEN.fullmatch(x) for x in (job,other)) or job==other:
        raise ValueError('invalid pilot identifiers')
    name='cloudpath-approval-'+job
    props=('DynamicUser=yes','PrivateNetwork=yes','ProtectHome=yes','ProtectSystem=strict','PrivateTmp=yes','NoNewPrivileges=yes','CapabilityBoundingSet=','RestrictAddressFamilies=AF_UNIX','KillMode=control-group','RuntimeMaxSec=25s','TimeoutStopSec=3s','UMask=0077','WorkingDirectory=/','RuntimeDirectory='+name,'RuntimeDirectoryMode=0700','RuntimeDirectoryPreserve=no')
    return ['/usr/bin/sudo','-k','--','/usr/bin/systemd-run','--quiet','--wait','--pipe','--collect','--unit='+name+'.service',*['--property='+p for p in props],'/usr/bin/python3','-I','-S','-B','-c',WORKER,job,other]


def validate(worker, uid, netns, observed, job):
    if type(worker) is not dict or set(worker)!={'uid','pid','netns','checks'}: return False
    if any(type(worker[k]) is not int or worker[k]<=0 for k in ('uid','pid','netns')): return False
    if worker['uid']==uid or worker['netns']==netns: return False
    checks=worker['checks']
    if type(checks) is not dict or set(checks)!=CHECKS or not all(v is True for v in checks.values()): return False
    return observed=={'MainPID':str(worker['pid']),'DynamicUser':'yes','PrivateNetwork':'yes','ActiveState':'active','RuntimeDirectory':'cloudpath-approval-'+job,'RuntimeDirectoryPreserve':'no'}


def probe():
    result={'schema':'cloudpath-h2f5ao-offline-approval-boundary-v1','status':'NOT_VERIFIED','actual_aws':'NOT_PERFORMED','actual_credentials':'NOT_PERFORMED','production_trusted_approval':'NOT_PERFORMED','reboot_durability':'NOT_PERFORMED','live_admission':'DENIED','release_approval':'PENDING','checks':{}}
    if os.geteuid()==0 or not os.isatty(0) or not Path('/run/systemd/system').is_dir():
        result['reason']='NONROOT_INTERACTIVE_SYSTEMD_REQUIRED'; return result
    job,other=uuid.uuid4().hex,uuid.uuid4().hex
    name='cloudpath-approval-'+job; directory=Path('/run')/name; proc=None
    env={'PATH':'/usr/bin:/bin','LANG':'C'}
    try:
        print('Offline only: fixed synthetic approval, consume once, revoke; no AWS, credentials, or network.',flush=True)
        if input('Authorize this one-time offline pilot by typing OFFLINE APPROVAL: ')!='OFFLINE APPROVAL':
            result['reason']='OPERATOR_DECLINED'; return result
        if directory.exists(): raise RuntimeError('UNEXPECTED_EXISTING_DIRECTORY')
        proc=subprocess.Popen(command(job,other),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=None,env=env,close_fds=True)
        if not select.select([proc.stdout],[],[],90)[0]: raise RuntimeError('OPERATOR_OR_SERVICE_TIMEOUT')
        raw=proc.stdout.readline(8193)
        if len(raw)>8192: raise RuntimeError('OUTPUT_LIMIT')
        worker=json.loads(raw)
        keys=('MainPID','DynamicUser','PrivateNetwork','ActiveState','RuntimeDirectory','RuntimeDirectoryPreserve')
        out=subprocess.run(['/usr/bin/systemctl','show',name+'.service',*['--property='+k for k in keys]],capture_output=True,text=True,timeout=4,check=True,env=env)
        observed=dict(line.split('=',1) for line in out.stdout.splitlines())
        valid=validate(worker,os.geteuid(),os.stat('/proc/self/ns/net').st_ino,observed,job)
        # Try access to known existing records without truncating or writing any bytes.
        denied={}
        for label,flags in [('caller_read_denied',os.O_RDONLY),('caller_write_denied',os.O_WRONLY)]:
            try:
                fd=os.open(directory/(job+'.json'),flags|os.O_NOFOLLOW|os.O_NONBLOCK); os.close(fd); denied[label]=False
            except PermissionError: denied[label]=True
            except OSError: denied[label]=False
        rest,_=proc.communicate(timeout=30)
        for _ in range(30):
            if not os.path.lexists(directory): break
            time.sleep(0.1)
        result['checks']={**(worker['checks'] if valid else {}),**denied,'independent_unit_verified':valid,'service_exit_zero':proc.returncode==0 and not rest,'runtime_directory_removed':not os.path.lexists(directory)}
        if valid and all(v is True for v in result['checks'].values()): result['status']='OFFLINE_APPROVAL_BOUNDARY_PARTIAL_PASS'
        else: result['reason']='BOUNDARY_OR_CLEANUP_NOT_VERIFIED'
    except Exception as e: result['reason']=type(e).__name__
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()
    return result
