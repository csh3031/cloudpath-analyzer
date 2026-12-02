"""Fixed synthetic child lifetime guard; Linux only, not whole-tree containment.
The QA calibration runs only in a dedicated single-threaded subprocess.
"""
import ctypes
import os
import select
import signal
import sys
import time
import json


def _prctl(option, arg=0):
    fn=ctypes.CDLL(None,use_errno=True).prctl
    fn.argtypes=[ctypes.c_int,*([ctypes.c_ulong]*4)]
    fn.restype=ctypes.c_int
    if fn(option,arg,0,0,0)!=0:
        raise OSError(ctypes.get_errno(),'mock lifetime control unavailable')


def _parent(expected):
    if type(expected) is not int or expected<=1 or os.getppid()!=expected:
        raise RuntimeError('MOCK_LIFETIME_PARENT_MISMATCH')


def verify(expected):
    _parent(expected)
    value=ctypes.c_int()
    _prctl(2,ctypes.addressof(value)) # PR_GET_PDEATHSIG
    if value.value!=signal.SIGKILL:
        raise RuntimeError('MOCK_LIFETIME_NOT_ARMED')
    _parent(expected)


def arm(expected):
    if not sys.platform.startswith('linux') or os.geteuid()==0:
        raise RuntimeError('MOCK_LIFETIME_NONROOT_LINUX_REQUIRED')
    _parent(expected)
    _prctl(1,signal.SIGKILL) # PR_SET_PDEATHSIG
    verify(expected)


def _wait(pid,timeout):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        got,status=os.waitpid(pid,os.WNOHANG)
        if got:return status
        time.sleep(.01)
    raise RuntimeError('MOCK_LIFETIME_QA_TIMEOUT')


def _case(armed):
    # Only called inside the isolated QA subprocess with subreaper enabled.
    rr,rw=os.pipe(); hr,hw=os.pipe(); p=None; c=None
    try:
        p=os.fork()
        if p==0:
            try:
                os.close(rr);os.close(hw)
                parent=os.getpid(); child=os.fork()
                if child==0:
                    try:
                        if armed:arm(parent)
                        os.write(rw,(str(os.getpid())+'\n').encode('ascii'))
                        os.close(rw)
                        os._exit(0 if os.read(hr,1)==b'X' else 2)
                    except BaseException:os._exit(2)
                os.close(rw)
                # Intermediate parent stays alive until test controller terminates it.
                os.read(hr,1)
            except BaseException:pass
            os._exit(2)
        os.close(rw);rw=None;os.close(hr);hr=None
        if not select.select([rr],[],[],3)[0]:raise RuntimeError('MOCK_LIFETIME_QA_READY_TIMEOUT')
        raw=os.read(rr,64)
        if not raw.endswith(b'\n') or not raw.strip().isdigit():raise RuntimeError('MOCK_LIFETIME_QA_PROTOCOL')
        candidate=int(raw)
        # Verify reported PID before using it for cleanup.
        if candidate<=1 or candidate==p:
            raise RuntimeError('MOCK_LIFETIME_QA_PARENT_MISMATCH')
        with open(f'/proc/{candidate}/status',encoding='ascii') as f:
            if int(next(line.split()[1] for line in f if line.startswith('PPid:')))!=p:
                raise RuntimeError('MOCK_LIFETIME_QA_PARENT_MISMATCH')
        c=candidate
        os.kill(p,signal.SIGKILL)
        status=_wait(p,3);p=None
        if not os.WIFSIGNALED(status) or os.WTERMSIG(status)!=signal.SIGKILL:raise RuntimeError('MOCK_LIFETIME_QA_PARENT_STATUS')
        # Keep the control pipe open. EOF cannot explain the armed child's exit.
        if not armed:
            got,_=os.waitpid(c,os.WNOHANG)
            if got:c=None;raise RuntimeError('MOCK_LIFETIME_QA_CONTROL_EXITED')
            os.write(hw,b'X')
        status=_wait(c,3);c=None
        if armed:
            if not os.WIFSIGNALED(status) or os.WTERMSIG(status)!=signal.SIGKILL:raise RuntimeError('MOCK_LIFETIME_QA_SIGNAL_MISMATCH')
            return 'SIGNALLED_AND_REAPED'
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status)!=0:raise RuntimeError('MOCK_LIFETIME_QA_CONTROL_STATUS')
        return 'SURVIVED_PARENT_EXIT_THEN_REAPED'
    finally:
        for fd in (rr,rw,hr,hw):
            if fd is not None:os.close(fd)
        # Only the test's own direct or adopted children, never arbitrary PIDs.
        for pid in (p,c):
            if pid is not None:
                try:os.kill(pid,signal.SIGKILL)
                except ProcessLookupError:pass
                try:_wait(pid,3)
                except (ChildProcessError,RuntimeError):pass
        # Reap any unknown adopted test child after pipe EOF; bounded.
        deadline=time.monotonic()+1
        while time.monotonic()<deadline:
            try:got,_=os.waitpid(-1,os.WNOHANG)
            except ChildProcessError:break
            if not got:time.sleep(.01)


def qa_main():
    if len(sys.argv)!=1 or not sys.platform.startswith('linux') or os.geteuid()==0:return 2
    # Private QA process only, not the product or worker's parent.
    _prctl(36,1) # PR_SET_CHILD_SUBREAPER
    result={'control':_case(False),'armed':_case(True),'control_pipe_open_during_parent_exit':True,
            'scope':'FIXED_SYNTHETIC_DIRECT_CHILD_ONLY','status':'MOCK_LIFETIME_CALIBRATION_PASS'}
    print(json.dumps(result,sort_keys=True),flush=True)
    return 0

if __name__=='__main__':
    try:sys.exit(qa_main())
    except Exception:sys.exit(2)
