import copy
import io
import json
import zipfile
import pytest
from scripts import collector_syscall_evidence as q


def fixture():
    r = dict(schema='cloudpath-h2f5p-syscall-qa-v1',status='SYSCALL_OBSERVATION_PARTIAL_PASS',reason=None,product_gate='OPEN',actual_aws=False,source_before=677,source_after=677,calibration=copy.deepcopy(q.CALIBRATION),combined=copy.deepcopy(q.COMBINED),raw_trace_exported=False,qa_sha256=q.QA_SHA256,strace_version='strace -- version 6.8')
    s = dict(schema='cloudpath-local-command-report-v1',status='EXIT_ZERO',returncode=0,interrupted_signals=[],wrapper_error=None,script_sha256_before=q.SCRIPT_SHA256,script_sha256_after=q.SCRIPT_SHA256)
    return r,s


def pack(r,s,*,bad_hash=False,extra=False,raw=None,link=True):
    c = json.dumps(r).encode() if raw is None else raw
    if link: s.update(console_sha256=q.sha(c),console_bytes=len(c))
    b = json.dumps(s).encode()
    checks = ((('0'*64 if bad_hash else q.sha(c))+'  console.log\n'+q.sha(b)+'  summary.json\n').encode())
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w') as z:
        z.writestr('console.log',c);z.writestr('summary.json',b);z.writestr('SHA256SUMS',checks)
        if extra:z.writestr('unexpected.txt','x')
    return out.getvalue()


def test_valid():
    out=q.validate_report(pack(*fixture()));assert out['status']=='HISTORICAL_SYSCALL_EVIDENCE_CONSISTENT' and out['product_gate']=='OPEN'


@pytest.mark.parametrize('key,value', [('schema','other'),('status','PASS'),('reason','error'),('product_gate','CLOSED'),('actual_aws',True),('raw_trace_exported',True),('qa_sha256','0'*64),('strace_version','strace -- version 6.9'),('source_before',676),('source_after',678),('source_after',677.0),('extra',True)])
def test_report_mutation(key,value):
    r,s=fixture();r[key]=value
    with pytest.raises(q.EvidenceError):q.validate_report(pack(r,s))


@pytest.mark.parametrize('key,value',[('status','EXIT_NONZERO'),('returncode',1),('returncode',False),('interrupted_signals',[15]),('wrapper_error','error'),('script_sha256_before','0'*64),('script_sha256_after','0'*64),('schema','other')])
def test_wrapper_mutation(key,value):
    r,s=fixture();s[key]=value
    with pytest.raises(q.EvidenceError):q.validate_report(pack(r,s))


@pytest.mark.parametrize('group,key,value',[('calibration','child_observed',False),('calibration','file_open_and_unlink',False),('calibration','loopback_socket_calls_observed',False),('calibration','traced_processes',1),('calibration','traced_processes',2.0),('combined','control_file_access_observed',False),('combined','existing_combined_probe','FAIL'),('combined','post_boundary_process_creation_calls',1),('combined','post_boundary_selected_network_calls',1),('combined','post_boundary_selected_network_calls',False),('combined','traced_processes',2),('combined','restricted_file_calls',{}),('combined','unexpected',0)])
def test_nested_mutation(group,key,value):
    r,s=fixture();r[group][key]=value
    with pytest.raises(q.EvidenceError):q.validate_report(pack(r,s))


@pytest.mark.parametrize('name',['allowed/read.bin','allowed/write.bin','outside/read.bin','outside/write.bin'])
def test_file_mutation(name):
    r,s=fixture();r['combined']['restricted_file_calls'][name]='UNKNOWN'
    with pytest.raises(q.EvidenceError):q.validate_report(pack(r,s))


@pytest.mark.parametrize('key',['reason','combined','calibration','raw_trace_exported'])
def test_missing(key):
    r,s=fixture();del r[key]
    with pytest.raises(q.EvidenceError):q.validate_report(pack(r,s))


def test_bad_hash():
    with pytest.raises(q.EvidenceError):q.validate_report(pack(*fixture(),bad_hash=True))


def test_extra_member():
    with pytest.raises(q.EvidenceError):q.validate_report(pack(*fixture(),extra=True))


def test_duplicate_json():
    r,s=fixture();raw=json.dumps(r).replace('"reason": null','"reason": null, "reason": null').encode()
    with pytest.raises(q.EvidenceError):q.validate_report(pack(r,s,raw=raw))


def test_console_link():
    r,s=fixture();s.update(console_bytes=0,console_sha256='0'*64)
    with pytest.raises(q.EvidenceError):q.validate_report(pack(r,s,link=False))


@pytest.mark.parametrize('data',[b'',b'not a ZIP',b'x'*65537])
def test_bad_zip(data):
    with pytest.raises(q.EvidenceError):q.validate_report(data)
