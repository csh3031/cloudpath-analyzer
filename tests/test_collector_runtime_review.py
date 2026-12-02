import copy
import pytest
from scripts import collector_runtime_review as r
from test_collector_admission_review import request_args


def report():
    return dict(schema='cloudpath-combined-boundary-v1',status='COMBINED_BOUNDARY_PROBE_PASS',
                reason=None,control=r._group(False,None),restricted=r._group(True,7),
                actual_aws=False,release_approval='PENDING',scope='SAME_PROCESS_SYNTHETIC_ONLY',
                syscall_observation='NOT_PERFORMED',packet_positive_control='NOT_PERFORMED',
                source_sha256=dict(r._SOURCE))


def denied(out):
    assert out['live_admission']=='DENIED' and out['product_gate']=='OPEN'
    assert out['actual_dispatch'] is False and out['plan_executed'] is False


def test_valid_current_review(request_args,monkeypatch):
    seen=[]
    monkeypatch.setattr(r.boundary,'run_probe',lambda:seen.append(1) or report())
    before=copy.deepcopy(request_args)
    out=r.review_current(**request_args);denied(out)
    assert out['status']=='SYNTHETIC_READINESS_PARTIAL_PASS' and seen==[1]
    assert request_args==before


@pytest.mark.parametrize('key,value',[('cancelled',True),('now',1100),('attempts_used',2),('operation','bad'),('counter_report',b''),('syscall_report',b'bad')])
def test_bad_review_never_runs(request_args,monkeypatch,key,value):
    monkeypatch.setattr(r.boundary,'run_probe',lambda:pytest.fail('must not run'))
    request_args[key]=value
    out=r.review_current(**request_args);denied(out)
    assert out['current_boundary']=='NOT_PERFORMED'


@pytest.mark.parametrize('seq',[(False,), (True,False)])
def test_source_mismatch(request_args,monkeypatch,seq):
    checks=iter(seq); seen=[]
    monkeypatch.setattr(r,'_sources_match',lambda:next(checks))
    monkeypatch.setattr(r.boundary,'run_probe',lambda:seen.append(1) or report())
    out=r.review_current(**request_args);denied(out)
    assert out['reason']=='BOUNDARY_SOURCE_MISMATCH' and len(seen)==len(seq)-1


@pytest.mark.parametrize('path,value',[
    (('status',),'NOT_VERIFIED'),(('status',),'FAIL'),(('actual_aws',),True),
    (('release_approval',),'APPROVED'),(('reason',),'unexpected'),(('scope',),'LIVE'),
    (('restricted','landlock_abi'),True),(('restricted','landlock_abi'),2),
    (('restricted','network','observations'),True),(('restricted','network','rx_packets_after'),False),
    (('restricted','network','tx_packets_after'),1),(('restricted','network','namespace_separate'),False),
    (('restricted','network','same_host_uid'),False),(('restricted','network','only_loopback'),False),
    (('restricted','file_checks','outside_read'),'OK'),(('restricted','file_checks','allowed_write'),'DENIED'),
    (('restricted','parent_write_effects_verified'),False),(('restricted','mock_audit_verified'),False),
    (('control','file_checks','outside_write'),'DENIED'),(('source_sha256',),{}),
    (('syscall_observation',),'PASS'),(('packet_positive_control',),'PASS')])
def test_bad_current_report(request_args,monkeypatch,path,value):
    d=report(); parent=d
    for k in path[:-1]: parent=parent[k]
    parent[path[-1]]=value
    monkeypatch.setattr(r.boundary,'run_probe',lambda:d)
    out=r.review_current(**request_args);denied(out)
    assert out['current_boundary']=='NOT_VERIFIED' and out['status']=='REVIEW_BLOCKED'


@pytest.mark.parametrize('value',[None,{},[],{'restricted':None}])
def test_missing_report(request_args,monkeypatch,value):
    monkeypatch.setattr(r.boundary,'run_probe',lambda:value)
    out=r.review_current(**request_args);denied(out);assert out['status']=='REVIEW_BLOCKED'


def test_extra_field():
    d=report();d['extra']=True;assert not r._valid_probe(d)


def test_probe_exception(request_args,monkeypatch):
    def fail(): raise OSError('secret-canary')
    monkeypatch.setattr(r.boundary,'run_probe',fail)
    out=r.review_current(**request_args);denied(out)
    assert out['reason']=='CURRENT_PROBE_ERROR' and 'secret-canary' not in repr(out)


def test_actual_pins():
    assert r._sources_match()
