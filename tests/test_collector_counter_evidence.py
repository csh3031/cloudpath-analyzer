import io
import json
import zipfile

import pytest
from scripts import collector_counter_evidence as e


def report():
    r = {"schema":"cloudpath-h2f5n-isolated-qa-v2", "status":"ISOLATED_COUNTER_CALIBRATION_PASS",
         "product_gate":"OPEN", "reason":None, "diagnostic_sha256":e.QA_SHA256,
         "actual_aws":False, "host_admin_requested":False, "product_code_executed":False,
         "host_uid_unchanged":True, "namespace_net_admin":True, "namespace_separate":True,
         "single_uid_mapping":True, "source_before":675, "source_after":675,
         "traffic_scope":"disposable namespace IPv4 loopback only",
         "sample":{"before":dict.fromkeys(e.COUNTERS,0), "after":dict(e.COUNTERS),
                   "delta":dict(e.COUNTERS), "synthetic_datagrams":4}}
    s = {"schema":"cloudpath-local-command-report-v1", "status":"EXIT_ZERO", "returncode":0,
         "interrupted_signals":[], "wrapper_error":None,
         "script_sha256_before":e.SCRIPT_SHA256, "script_sha256_after":e.SCRIPT_SHA256}
    return r,s


def pack(r=None,s=None, raw=None, change=None, extras=None):
    rr,ss=report()
    r=rr if r is None else r
    s=ss if s is None else s
    console=json.dumps(r).encode() if raw is None else raw
    s.update(console_sha256=e.sha(console),console_bytes=len(console))
    files={"console.log":console,"summary.json":json.dumps(s).encode()}
    files["SHA256SUMS"]="".join(e.sha(v)+"  "+k+"\n" for k,v in files.items()).encode()
    if change: files.update(change)
    if extras: files.update(extras)
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for k,v in files.items(): z.writestr(k,v)
    return out.getvalue()


def test_good():
    data=pack()
    assert e.validate_report(data)=={"status":"HISTORICAL_COUNTER_EVIDENCE_CONSISTENT",
           "report_sha256":e.sha(data),"product_gate":"OPEN","scope":"local evidence consistency only"}


@pytest.mark.parametrize("field,bad", [
    ("schema","wrong"),("status","FAIL"),("product_gate","PASS"),("reason","wrong"),
    ("diagnostic_sha256","0"*64),("actual_aws",True),("host_admin_requested",True),
    ("product_code_executed",True),("host_uid_unchanged",False),("namespace_net_admin",False),
    ("namespace_separate",False),("single_uid_mapping",False),("source_before",674),
    ("source_after",676),("traffic_scope","external"),("actual_aws",0)])
def test_bad_report(field,bad):
    r,s=report();r[field]=bad
    with pytest.raises(e.EvidenceError):e.validate_report(pack(r,s))


@pytest.mark.parametrize("field,bad", [
    ("returncode",False),("returncode",2),("status","FAIL"),("interrupted_signals",[2]),
    ("wrapper_error","error"),("script_sha256_before","0"*64),("script_sha256_after","0"*64)])
def test_bad_wrapper(field,bad):
    r,s=report();s[field]=bad
    with pytest.raises(e.EvidenceError):e.validate_report(pack(r,s))


@pytest.mark.parametrize("key,field,bad", [
    ("before","rx_bytes",1),("before","rx_packets",False),("after","rx_packets",5),
    ("delta","tx_bytes",211),("delta","tx_packets",4.0)])
def test_bad_counter(key,field,bad):
    r,s=report();r["sample"][key][field]=bad
    with pytest.raises(e.EvidenceError):e.validate_report(pack(r,s))


def test_wrong_datagrams():
    r,s=report();r["sample"]["synthetic_datagrams"]=5
    with pytest.raises(e.EvidenceError):e.validate_report(pack(r,s))


def test_wrong_hash():
    with pytest.raises(e.EvidenceError):e.validate_report(pack(change={"console.log":b"{}"}))


def test_extra_file():
    with pytest.raises(e.EvidenceError):e.validate_report(pack(extras={"../unexpected":b"x"}))


def test_duplicate_json():
    with pytest.raises(e.EvidenceError):e.validate_report(pack(raw=b'{"a":1,"a":2}'))


def test_bad_zip():
    with pytest.raises(e.EvidenceError):e.validate_report(b"not a zip")


def test_size():
    with pytest.raises(e.EvidenceError):e.validate_report(b"x"*(e.MAX_BYTES+1))
