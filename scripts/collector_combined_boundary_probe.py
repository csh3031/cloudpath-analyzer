"""Combined, fixed synthetic boundary trial. No live Collector or network traffic."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from scripts import collector_namespace_probe as net
from scripts import collector_file_boundary_probe as files
from scripts.collector_mock_process import _environment, _verify_child, _unique

WORKER = Path(__file__).resolve().with_name('collector_combined_boundary_worker.py')


def _file_evidence(raw, isolated):
    try:
        data = json.loads(raw, object_pairs_hook=_unique)
        if type(data) is not dict or set(data) != {'status', 'abi', 'checks'}:
            raise ValueError('shape')
        if data == {'status':'NOT_VERIFIED', 'abi':None, 'checks':None} and isolated:
            raise net.Unavailable('LANDLOCK_UNAVAILABLE')
        if data['status'] != 'OBSERVED':
            raise ValueError('status')
        abi = data['abi']
        if (isolated and (type(abi) is not int or abi < 3)) or (not isolated and abi is not None):
            raise ValueError('ABI')
        if data['checks'] != (files.RESTRICTED if isolated else files.CONTROL):
            raise ValueError('checks')
        return abi
    except (ValueError, TypeError, UnicodeError):
        raise net.Violation('FILE_BOUNDARY_EVIDENCE_MISMATCH') from None


def _effects(root, isolated):
    return all((root/g/'read.bin').read_bytes() == b'A' for g in ('allowed','outside')) and (root/'allowed/write.bin').read_bytes() == b'B' and (root/'outside/write.bin').read_bytes() == (b'A' if isolated else b'B')


def _one(parent, isolated):
    with tempfile.TemporaryDirectory(prefix='cp-combined-fixture-', dir='/tmp') as scratch:
        root = Path(scratch)
        for group in ('allowed','outside'):
            (root/group).mkdir(mode=0o700)
            for operation in ('read','write'):
                p = root/group/f'{operation}.bin'
                with p.open('xb') as f:
                    f.write(b'A')
                p.chmod(0o600)
        read_fd, write_fd = os.pipe()
        proc = None
        try:
            command = [sys.executable,'-I','-S','-B',str(WORKER),str(read_fd),'restricted' if isolated else 'control']
            if isolated:
                command = [str(net.UNSHARE),'--user','--map-current-user','--net','--',*command]
            deadline = time.monotonic() + net.TIMEOUT
            proc = subprocess.Popen(command,cwd=root,env=_environment(root),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True,pass_fds=(read_fd,),shell=False,bufsize=0)
            os.close(read_fd); read_fd = None
            if net._line(proc.stdout,deadline,64) != b'CP_COMBINED_READY_V1':
                raise net.Violation('WORKER_PROTOCOL_MISMATCH')
            before = net._snapshot(proc.pid)
            net._compare(parent,before,before,isolated,os.getpid(),os.geteuid())
            os.write(write_fd,b'G')
            abi = _file_evidence(net._line(proc.stdout,deadline,2048),isolated)
            raw = net._line(proc.stdout,deadline,2048)
            try:
                _verify_child(raw,os.getpid())
                if json.loads(raw)['pid'] != proc.pid:
                    raise ValueError('pid')
            except Exception:
                raise net.Violation('WORKLOAD_EVIDENCE_MISMATCH') from None
            after = net._snapshot(proc.pid)
            evidence = net._compare(parent,before,after,isolated,os.getpid(),os.geteuid())
            if not _effects(root,isolated):
                raise net.Violation('PARENT_FILE_EFFECT_MISMATCH')
            os.write(write_fd,b'X')
            if proc.wait(timeout=max(0.01,deadline-time.monotonic())) != 0 or proc.stdout.read(1):
                raise net.Violation('WORKER_EXIT_MISMATCH')
            return {'network':evidence,'landlock_abi':abi,'file_checks':dict(files.RESTRICTED if isolated else files.CONTROL),'parent_write_effects_verified':True,'mock_audit_verified':True}
        except (OSError,subprocess.TimeoutExpired):
            raise net.Unavailable('LOCAL_EXECUTION_UNAVAILABLE') from None
        finally:
            if read_fd is not None: os.close(read_fd)
            os.close(write_fd)
            if proc is not None:
                if proc.poll() is None: proc.kill(); proc.wait()
                proc.stdout.close()


def run_probe():
    report = {'schema':'cloudpath-combined-boundary-v1','status':'NOT_VERIFIED','reason':None,'control':None,'restricted':None,'actual_aws':False,'release_approval':'PENDING','scope':'SAME_PROCESS_SYNTHETIC_ONLY','syscall_observation':'NOT_PERFORMED','packet_positive_control':'NOT_PERFORMED'}
    try:
        if not sys.platform.startswith('linux') or os.geteuid()==0:
            raise net.Unavailable('NONROOT_LINUX_REQUIRED')
        if not net.UNSHARE.is_file():
            raise net.Unavailable('UNSHARE_UNAVAILABLE')
        names = ('collector_combined_boundary_probe.py','collector_combined_boundary_worker.py','collector_file_boundary_probe.py','collector_namespace_probe.py','collector_mock_process.py','collector_mock_process_worker.py')
        report['source_sha256'] = {n:hashlib.sha256(WORKER.with_name(n).read_bytes()).hexdigest() for n in names}
        parent=net._snapshot(os.getpid())
        report['control']=_one(parent,False)
        report['restricted']=_one(parent,True)
        report['status']='COMBINED_BOUNDARY_PROBE_PASS'
    except net.Unavailable as e:
        report['reason']=str(e)
    except net.Violation as e:
        report.update(status='FAIL',reason=str(e))
    except (OSError,ValueError):
        report['reason']='LOCAL_OBSERVER_UNAVAILABLE'
    return report


if __name__=='__main__':
    if len(sys.argv)!=1: sys.exit(2)
    r=run_probe();print(json.dumps(r,sort_keys=True));sys.exit(0 if r['status']=='COMBINED_BOUNDARY_PROBE_PASS' else 2)
