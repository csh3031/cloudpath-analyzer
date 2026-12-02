import os
import subprocess
import sys
import threading
import pytest
from scripts import collector_mock_fd_boundary as m
from scripts import collector_mock_isolated as isolated
from scripts.collector_plan import PlanError

@pytest.mark.parametrize('value,mode',[('00',0),('01',1),('0100002',2)])
def test_mode(value,mode):
    assert m.access_mode('pos: 0\nflags: '+value+'\n') == mode

@pytest.mark.parametrize('value',['','8','-1','03','0\nflags: 0','10000000000000000','010000000'])
def test_invalid_flags(value):
    with pytest.raises(RuntimeError): m.access_mode('flags: '+value)

@pytest.mark.parametrize('kind',['same','changed','missing'])
def test_snapshot_comparison(kind):
    before={i: ('fixture',i) for i in range(4)}
    after=dict(before)
    if kind=='changed':after[3]=('different',3)
    if kind=='missing':after.pop(3)
    if kind=='same':assert m.verify(before,after)['observations']==2
    else:
        with pytest.raises(RuntimeError):m.verify(before,after)

def test_real_control():
    _, boundary=isolated._trial(threading.Event(),5,False)
    assert boundary['fd_boundary']=={'observations':2,'handle_count':4,'scope':'EXPECTED_HANDLES_AT_PROTOCOL_BARRIERS_ONLY'}

@pytest.mark.parametrize('extra',[False,True])
def test_owned_child_handle_observation(tmp_path,extra):
    read,write=os.pipe()
    child=None
    with (tmp_path/'synthetic.bin').open('wb') as fixture:
        try:
            code='import os,sys; print("READY",flush=True); os.read(int(sys.argv[1]),1)'
            child=subprocess.Popen([sys.executable,'-I','-S','-B','-c',code,str(read)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True,pass_fds=(read,fixture.fileno()) if extra else (read,))
            expected=m.expected_handles(read,write,child.stdout.fileno())
            assert child.stdout.readline()==b'READY\n'
            if extra:
                with pytest.raises(RuntimeError,match='BOUNDARY_NOT_VERIFIED'):m.observe_child(child,expected)
            else:assert len(m.observe_child(child,expected))==4
            os.write(write,b'X'); assert child.wait(timeout=3)==0
        finally:
            if child is not None:
                if child.poll() is None:child.kill();child.wait(timeout=3)
                child.stdout.close()
            os.close(read);os.close(write)

def test_identity_mismatch(tmp_path):
    r,w=os.pipe();child=None
    try:
        child=subprocess.Popen([sys.executable,'-I','-S','-B','-c','import os,sys;print("READY",flush=True);os.read(int(sys.argv[1]),1)',str(r)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,pass_fds=(r,),close_fds=True)
        assert child.stdout.readline()==b'READY\n'
        expected=m.expected_handles(r,w,child.stdout.fileno());expected[r]=expected[0]
        with pytest.raises(RuntimeError):m.observe_child(child,expected)
        os.write(w,b'X');assert child.wait(timeout=3)==0
    finally:
        if child is not None:
            if child.poll() is None:child.kill();child.wait(timeout=3)
            child.stdout.close()
        os.close(r);os.close(w)

def test_observation_failure_consumes_approval(tmp_path,monkeypatch):
    p=tmp_path/'ledger';p.mkdir(mode=0o700)
    isolated.transition(p,*isolated.context(),1001,'REGISTER')
    def fail(*args):raise RuntimeError('MOCK_FD_BOUNDARY_NOT_VERIFIED')
    monkeypatch.setattr(isolated,'_trial',fail)
    with pytest.raises(PlanError,match='BOUNDARY_NOT_VERIFIED'):isolated.execute_isolated(p,threading.Event())
    assert isolated.transition(p,*isolated.context(),1001,'INSPECT')['state']=='ABANDONED'
