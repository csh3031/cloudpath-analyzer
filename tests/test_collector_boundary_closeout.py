import copy
import io
import json
import zipfile
import pytest
from scripts import collector_boundary_closeout as q


def fixture():
    return copy.deepcopy(q.CALIBRATION),copy.deepcopy(q.INTEGRATED),dict(schema='cloudpath-local-command-report-v1',status='EXIT_ZERO',returncode=0,interrupted_signals=[],wrapper_error=None,script_sha256_before=q.SCRIPT_SHA256,script_sha256_after=q.SCRIPT_SHA256)


def pack(c,r,s,*,before=717,after=717,extra=False,wrong_hash=False,raw=None,link=True):
    text=raw if raw is not None else f'[SOURCE BEFORE] {before}\n{json.dumps(c)}\n[SOURCE AFTER] {after}\n{json.dumps(r)}\n'.encode()
    if link:s.update(console_sha256=q.counter.sha(text),console_bytes=len(text))
    summary=json.dumps(s).encode()
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w') as z:
        z.writestr('console.log',text);z.writestr('summary.json',summary)
        z.writestr('SHA256SUMS',('0'*64 if wrong_hash else q.counter.sha(text))+'  console.log\n'+q.counter.sha(summary)+'  summary.json\n')
        if extra:z.writestr('extra','x')
    return out.getvalue()


def test_structural_valid_but_not_pinned():
    data=pack(*fixture());assert q.validate_integrated(data)['product_gate']=='OPEN'
    assert q.review(None,None,data)['evidence']['integrated']=='NOT_VERIFIED'


@pytest.mark.parametrize('key,value',[('actual_dispatch',True),('ledger_state','CLAIMED'),('live_admission','ALLOWED'),('product_gate','CLOSED'),('audit_sha256','0'*64),('direct_child_reaped',False),('contract_audit_binding','FAIL'),('status','PASS'),('syscall_calibration','FAIL')])
def test_integrated_mutations(key,value):
    c,r,s=fixture();r[key]=value
    with pytest.raises(q.counter.EvidenceError):q.validate_integrated(pack(c,r,s))


@pytest.mark.parametrize('group,key,value',[('fd_boundary','handle_count',5),('fd_boundary','observations',1),('network','rx_packets_after',1),('network','tx_packets_before',False),('network','namespace_separate',False),('syscall_boundary','mode',0),('syscall_boundary','added_filters',2),('resource_limits','Max open files',65)])
def test_nested_mutations(group,key,value):
    c,r,s=fixture();r['boundary'][group][key]=value
    with pytest.raises(q.counter.EvidenceError):q.validate_integrated(pack(c,r,s))


@pytest.mark.parametrize('key,value',[('returncode',False),('returncode',2),('wrapper_error','x'),('script_sha256_after','0'*64),('interrupted_signals',[15])])
def test_wrapper_mutations(key,value):
    c,r,s=fixture();s[key]=value
    with pytest.raises(q.counter.EvidenceError):q.validate_integrated(pack(c,r,s))


@pytest.mark.parametrize('kwargs',[{'before':716},{'after':718},{'extra':True},{'wrong_hash':True},{'raw':b'bad'},{'link':False}])
def test_bad_report(kwargs):
    with pytest.raises(q.counter.EvidenceError):q.validate_integrated(pack(*fixture(),**kwargs))


def test_calibration_mismatch():
    c,r,s=fixture();c['restricted']['socket']='ALLOWED'
    with pytest.raises(q.counter.EvidenceError):q.validate_integrated(pack(c,r,s))


def test_review_blocks_and_never_authorizes():
    r=q.review(None,b'',b'bad');assert r['status']=='REVIEW_BLOCKED' and r['current_runtime']=='NOT_VERIFIED'
    assert r['actual_dispatch'] is False and r['live_admission']=='DENIED' and r['product_gate']=='OPEN' and r['release_approval']=='PENDING'
    assert r['open_requirements']==list(q.OPEN)


def test_complete_path_still_denied(monkeypatch):
    monkeypatch.setattr(q,'_historical',lambda *a:'HISTORICAL_CONSISTENT_ONLY')
    r=q.review(None,None,None);assert r['status']=='HISTORICAL_SYNTHETIC_REVIEW_COMPLETE' and r['live_admission']=='DENIED' and r['open_requirements']==list(q.OPEN)
    r['open_requirements'].clear();assert q.review(None,None,None)['open_requirements']==list(q.OPEN)
