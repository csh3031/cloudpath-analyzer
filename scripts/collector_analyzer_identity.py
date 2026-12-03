"""Fixed offline service identity pilot, not a deployed Analyzer or live authority.
No real credential access, socket connection, privilege escalation attempt or AWS.
Only an operator authorized to administer the host may run the pilot.
"""
import json
import os
import re
import stat
import subprocess
import sys
import uuid
from pathlib import Path

PREFIX = 'cloudpath-offline-analyzer-'
UNIT = re.compile(PREFIX + r'[0-9a-f]{32}\.service\Z')
BLOCKED = ('/run/docker.sock', '/run/systemd/private', '/run/dbus/system_bus_socket', '/mnt')
PROPS = ('DynamicUser=yes', 'PrivateNetwork=yes', 'PrivateTmp=yes',
         'PrivateDevices=yes', 'ProtectHome=yes', 'ProtectSystem=strict',
         'NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'AmbientCapabilities=',
         'RestrictAddressFamilies=AF_UNIX', 'KillMode=control-group',
         'RuntimeMaxSec=20s', 'TimeoutStopSec=3s', 'UMask=0077',
         'WorkingDirectory=/', 'InaccessiblePaths=' + ' '.join('-'+x for x in BLOCKED))
# No real socket connections or sudo tests. Only metadata of fixed management paths.
WORKER = '''import os,json,stat
from pathlib import Path
paths = %r
s = dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
mountpoints = {line.split()[4] for line in Path('/proc/self/mountinfo').read_text().splitlines() if len(line.split())>5}
def observation(p):
    d={'mountpoint':p in mountpoints}
    try:
        st=os.stat(p)
        d.update(state='PRESENT', dev=st.st_dev, ino=st.st_ino, mode=st.st_mode,
                 writable=os.access(p,os.W_OK), searchable=os.access(p,os.X_OK))
    except PermissionError: d['state']='DENIED'
    except FileNotFoundError: d['state']='MISSING'
    except OSError: d['state']='ERROR'
    return d
print(json.dumps({'uid':os.geteuid(),'gid':os.getegid(),'groups':os.getgroups(),
 'no_new_privs':s['NoNewPrivs'].strip()=='1',
 'caps_zero':all(int(s[k],16)==0 for k in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd')),
 'netns':os.stat('/proc/self/ns/net').st_ino,
 'mntns':os.stat('/proc/self/ns/mnt').st_ino,
 'observations':{p:observation(p) for p in paths}}),flush=True)
''' % (BLOCKED,)


def command(unit):
    if type(unit) is not str or not UNIT.fullmatch(unit):
        raise ValueError('invalid unit')
    return ['/usr/bin/sudo','-k','--','/usr/bin/systemd-run','--quiet','--wait','--pipe','--collect',
            '--unit='+unit,*['--property='+p for p in PROPS],
            '/usr/bin/python3','-I','-S','-B','-c',WORKER]


def assess(worker, host_uid, host_netns, host_groups, host_paths):
    keys={'uid','gid','groups','no_new_privs','caps_zero','netns','paths_hidden'}
    if type(worker) is not dict or set(worker)!=keys:
        return False
    if any(type(worker[k]) is not int or worker[k]<=0 for k in ('uid','gid','netns')):
        return False
    groups=worker['groups']
    if type(groups) is not list or any(type(g) is not int or g<=0 for g in groups): return False
    if type(host_groups) is not set or not all(type(g) is int for g in host_groups): return False
    if type(host_paths) is not dict or set(host_paths)!=set(BLOCKED) or not all(type(v) is bool for v in host_paths.values()): return False
    paths=worker['paths_hidden']
    return (worker['uid']!=host_uid and worker['netns']!=host_netns
            and set(groups)<={worker['gid']}
            and not ((set(groups)|{worker['gid']}) & host_groups)
            and worker['no_new_privs'] is True and worker['caps_zero'] is True
            and type(paths) is dict and set(paths)==set(BLOCKED)
            and all(v is True for v in paths.values()))


def diagnose(worker, host_uid, host_netns, host_groups, host_paths):
    """Return only bounded boolean diagnostics, no identity numbers or raw process data."""
    checks = {'worker_schema': type(worker) is dict and set(worker)=={'uid','gid','groups','no_new_privs','caps_zero','netns','paths_hidden'},
              'host_group_schema': type(host_groups) is set and all(type(g) is int for g in host_groups),
              'host_path_schema': type(host_paths) is dict and set(host_paths)==set(BLOCKED) and all(type(v) is bool for v in host_paths.values())}
    if checks['worker_schema']:
        w=worker
        checks['positive_ids']=all(type(w[k]) is int and w[k]>0 for k in ('uid','gid','netns'))
        checks['group_schema']=type(w['groups']) is list and all(type(g) is int and g>0 for g in w['groups'])
        checks['distinct_uid']=type(w['uid']) is int and w['uid']!=host_uid
        checks['distinct_netns']=type(w['netns']) is int and w['netns']!=host_netns
        if checks['group_schema'] and checks['positive_ids']:
            checks['only_own_group']=set(w['groups'])<={w['gid']}
            if checks['host_group_schema']:
                checks['host_group_disjoint']=not bool((set(w['groups'])|{w['gid']}) & host_groups)
        checks['no_new_privs']=w['no_new_privs'] is True
        checks['caps_zero']=w['caps_zero'] is True
        paths=w['paths_hidden']
        checks['path_schema']=type(paths) is dict and set(paths)==set(BLOCKED)
        if checks['path_schema']:
            checks.update({'path_hidden:'+p: paths[p] is True for p in BLOCKED})
    return {'checks': checks, 'failed': sorted(k for k,v in checks.items() if not v),
            'host_path_exists': {p:host_paths[p] for p in BLOCKED} if checks['host_path_schema'] else {},
            'original_assess_pass': assess(worker,host_uid,host_netns,host_groups,host_paths)}


def host_nodes():
    """Only stat fixed paths. No connection or content read."""
    result={}
    for p in BLOCKED:
        try:
            st=os.stat(p)
            result[p]=(st.st_dev,st.st_ino,st.st_mode)
        except OSError:
            result[p]=None
    return result


def path_verdict(path, before, after, obs, distinct_mnt):
    """Require stable original and mount boundary; never accept socket type alone."""
    if distinct_mnt is not True:
        return 'MOUNT_NAMESPACE_NOT_VERIFIED'
    if before is None or after is None:
        return 'NO_HOST_EXISTENCE_CONTROL'
    if before != after:
        return 'HOST_OBJECT_CHANGED'
    kind = stat.S_IFDIR if path == '/mnt' else stat.S_IFSOCK
    if stat.S_IFMT(before[2]) != kind:
        return 'UNEXPECTED_HOST_OBJECT_TYPE'
    if type(obs) is not dict or obs.get('mountpoint') is not True:
        return 'EXACT_MOUNT_NOT_VERIFIED'
    if obs.get('state') in ('DENIED','MISSING') and set(obs)=={'mountpoint','state'}:
        return 'HIDDEN_WITH_HOST_EXISTENCE_CONTROL'
    if set(obs)!={'state','mountpoint','dev','ino','mode','writable','searchable'} or obs.get('state')!='PRESENT':
        return 'OBSERVATION_NOT_VERIFIED'
    if any(type(obs[k]) is not int or obs[k]<0 for k in ('dev','ino','mode')) or obs['ino']==0:
        return 'OBSERVATION_NOT_VERIFIED'
    if (obs['dev'],obs['ino'])==before[:2]:
        return 'ORIGINAL_OBJECT_VISIBLE'
    if stat.S_IFMT(obs['mode'])!=kind or stat.S_IMODE(obs['mode'])!=0:
        return 'REPLACEMENT_TYPE_OR_MODE_NOT_VERIFIED'
    if obs['writable'] is not False or obs['searchable'] is not False:
        return 'REPLACEMENT_ACCESS_NOT_DENIED'
    return 'MASKED_ZERO_MODE_REPLACEMENT'


def evaluate_worker(raw, before, after, host_mntns):
    keys={'uid','gid','groups','no_new_privs','caps_zero','netns','mntns','observations'}
    if type(raw) is not dict or set(raw)!=keys:
        raise RuntimeError('INVALID_WORKER_EVIDENCE')
    obs=raw['observations']
    if type(obs) is not dict or set(obs)!=set(BLOCKED):
        raise RuntimeError('INVALID_PATH_EVIDENCE')
    distinct=type(raw['mntns']) is int and raw['mntns']>0 and raw['mntns']!=host_mntns
    verdicts={p:path_verdict(p,before[p],after[p],obs[p],distinct) for p in BLOCKED}
    good={'HIDDEN_WITH_HOST_EXISTENCE_CONTROL','MASKED_ZERO_MODE_REPLACEMENT'}
    worker={k:v for k,v in raw.items() if k not in ('mntns','observations')}
    worker['paths_hidden']={p:v in good for p,v in verdicts.items()}
    return worker, verdicts, distinct


def probe():
    result={'status':'NOT_VERIFIED','live_admission':'DENIED','release_approval':'PENDING',
            'production_deployment':'NOT_PERFORMED','actual_aws':'NOT_PERFORMED',
            'effective_host_admin_policy':'NOT_PERFORMED','browser_transport':'NOT_PERFORMED'}
    try:
        if os.geteuid()==0 or not sys.stdin.isatty() or not Path('/run/systemd/system').is_dir():
            raise RuntimeError('ORDINARY_INTERACTIVE_SYSTEMD_REQUIRED')
        if input('Type OFFLINE IDENTITY PROBE to authorize a temporary synthetic service: ').strip()!='OFFLINE IDENTITY PROBE':
            raise RuntimeError('NOT_AUTHORIZED')
        before=host_nodes()
        host_paths={p:before[p] is not None for p in BLOCKED}
        host_mntns=os.stat('/proc/self/ns/mnt').st_ino
        groups=set(os.getgroups())|{os.getgid(),0}
        unit=PREFIX+uuid.uuid4().hex+'.service'
        r=subprocess.run(command(unit),stdout=subprocess.PIPE,stderr=None,stdin=None,
                         text=True,timeout=100,env={'PATH':'/usr/bin:/bin','LANG':'C'})
        result['service_exit_code']=r.returncode
        if r.returncode: raise RuntimeError('SERVICE_FAILED')
        raw=json.loads(r.stdout)
        w,verdicts,distinct_mnt=evaluate_worker(raw,before,host_nodes(),host_mntns)
        result['path_observation_verdicts']=verdicts
        result['distinct_mount_namespace']=distinct_mnt
        result['diagnostic']=diagnose(w,os.geteuid(),os.stat('/proc/self/ns/net').st_ino,groups,host_paths)
        if not result['diagnostic']['original_assess_pass']:
            raise RuntimeError('IDENTITY_BOUNDARY_NOT_VERIFIED')
        result.update(status='OFFLINE_ANALYZER_IDENTITY_PARTIAL_PASS',distinct_uid=True,
                      host_group_disjoint=True,no_new_privs=True,caps_zero=True,distinct_netns=True,
                      path_checks=verdicts)
    except (Exception,KeyboardInterrupt) as e:
        result['reason']=str(e) if isinstance(e,RuntimeError) else type(e).__name__
    return result
