import os
import pytest
from scripts import collector_mock_syscall_boundary as m

BASE = {'NoNewPrivs':0,'Seccomp':0,'Seccomp_filters':0}
CHILD = {'NoNewPrivs':1,'Seccomp':2,'Seccomp_filters':1}

def test_status():
    assert m.parse_status('Name:\tfoo\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n') == CHILD

@pytest.mark.parametrize('text',['','NoNewPrivs: 2\nSeccomp: 2\nSeccomp_filters: 1','NoNewPrivs: 1\nSeccomp: 1\nSeccomp_filters: 1','NoNewPrivs: 1\nSeccomp: 2\nSeccomp_filters: 0','NoNewPrivs: 1\nNoNewPrivs: 1\nSeccomp: 2\nSeccomp_filters: 1','NoNewPrivs: 1\nSeccomp: 2\nSeccomp_filters: -1'])
def test_invalid_status(text):
    with pytest.raises(RuntimeError): m.parse_status(text)

def test_verify():
    assert m.verify(BASE,CHILD,CHILD)['added_filters']==1

def test_inherited_filter():
    parent=dict(BASE,Seccomp=2,Seccomp_filters=3)
    child=dict(CHILD,Seccomp_filters=4)
    assert m.verify(parent,child,child)['observations']==2

@pytest.mark.parametrize('kind',['unchanged','extra','no_privs','changed'])
def test_reject(kind):
    before=dict(CHILD);after=dict(CHILD)
    if kind=='unchanged':before=after=dict(BASE)
    if kind=='extra':before=after=dict(CHILD,Seccomp_filters=2)
    if kind=='no_privs':before=after=dict(CHILD,NoNewPrivs=0)
    if kind=='changed':after=dict(CHILD,Seccomp_filters=2)
    with pytest.raises(RuntimeError):m.verify(BASE,before,after)

@pytest.mark.parametrize('pid',[0,-1,True,'1'])
def test_invalid_pid(pid):
    with pytest.raises(RuntimeError):m.observe(pid)

def test_actual_status():
    assert m.observe(os.getpid())['Seccomp'] in (0,2)

def test_actual_calibration():
    out=m.calibrate()
    assert out['status']=='SELECTED_SYSCALL_CALIBRATION_PASS'
    assert out['control']=={'socket':'ALLOWED','fork':'ALLOWED'}
    assert out['restricted']=={'socket':'DENIED','fork':'DENIED'}
    assert out['actual_dispatch'] is False
