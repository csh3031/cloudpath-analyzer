"""Historical synthetic boundary closeout, never an AWS execution authorization.

Only three pinned local QA report byte sequences are reviewed. No subprocess,
network, credential discovery, or real execution. The open requirements are fixed.
"""
import io
import json
import sys
import zipfile
import zlib
from pathlib import Path
from scripts import collector_counter_evidence as counter
from scripts import collector_syscall_evidence as syscall
from scripts.collector_admission_review import _historical, _COUNTER_REPORT, _SYSCALL_REPORT

INTEGRATED_REPORT = 'de8afa18ed0283c5d502d71aedb898b096f46fa17d3cb15eaa91fcb1cfbf2648'
SCRIPT_SHA256 = '43ef3ff32745db53269d09bde832d535d5933d7440a4d78c989b1278d9945663'
CALIBRATION = dict(actual_dispatch=False,control={'fork':'ALLOWED','socket':'ALLOWED'},
                   product_gate='OPEN',restricted={'fork':'DENIED','socket':'DENIED'},
                   status='SELECTED_SYSCALL_CALIBRATION_PASS')
BOUNDARY = {
    'fd_boundary': {'handle_count':4,'observations':2,'scope':'EXPECTED_HANDLES_AT_PROTOCOL_BARRIERS_ONLY'},
    'landlock_abi':7,
    'network': {'namespace_separate':True,'observations':2,'only_loopback':True,
                'rx_packets_after':0,'rx_packets_before':0,'same_host_uid':True,
                'tx_packets_after':0,'tx_packets_before':0,'zero_interface_counters':True},
    'parent_file_effects_verified':True,'parent_lifetime_confirmations':2,
    'resource_limits':{'Max address space':268435456,'Max core file size':0,'Max cpu time':5,
                       'Max file size':1048576,'Max open files':64},
    'resource_observations':2,
    'syscall_boundary':{'added_filters':1,'mode':2,'no_new_privs':1,'observations':2,
                        'scope':'SELECTED_SYSCALL_DENIAL_ONLY'}}
INTEGRATED = dict(actual_dispatch=False,audit_sha256='01c8ce7cce3a8daafe65421e6196ccb1fac21c22218a7357f76a8706c9d40f44',
                  boundary=BOUNDARY,contract_audit_binding='PASS',direct_child_reaped=True,
                  ledger_state='FINISHED',live_admission='DENIED',offline_contract_review='FIXED_SYNTHETIC_CONSISTENT',
                  product_gate='OPEN',schema='cloudpath-mock-isolated-v1',status='SYNTHETIC_ISOLATED_PARTIAL_PASS',syscall_calibration='PASS')
# Not derived from a caller-provided verdict. Historical evidence cannot satisfy any of these.
OPEN = ('TRUSTED_APPROVAL_AND_DURABLE_REVOCATION', 'LIVE_PROCESS_AND_CREDENTIAL_BOUNDARY',
        'LIVE_EFFECTIVE_IAM_AND_IDENTITY', 'LIVE_EGRESS_AND_TLS_ENFORCEMENT',
        'LIVE_REQUEST_RESPONSE_SCOPE_AND_DATA_LIFECYCLE', 'PROCESS_TREE_AND_SAFE_RESIDUAL_DISPOSITION',
        'ANALYZER_COLLECTOR_TRANSFER_AND_ISOLATION', 'FINAL_SEC_S8_SEC_UV', 'H2F4_EXIT_AND_RELEASE_GATES')


def validate_integrated(data):
    require = counter.require
    require(type(data) is bytes and 0 < len(data) <= counter.MAX_BYTES,'ZIP_SIZE')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries=z.infolist()
            require(len(entries)==3 and {x.filename for x in entries}==counter.NAMES,'ZIP_MEMBERS')
            require(all(not x.is_dir() and 0 < x.file_size <= counter.MAX_BYTES for x in entries)
                    and sum(x.file_size for x in entries)<=counter.MAX_BYTES,'ZIP_MEMBER_SIZE')
            files={x.filename:z.read(x) for x in entries}
        checks=files['SHA256SUMS'].decode('ascii').splitlines()
        require(len(checks)==2 and set(checks)=={counter.sha(files[n])+'  '+n for n in ('console.log','summary.json')},'REPORT_HASH')
        s=counter.decode(files['summary.json']);c=files['console.log']
        require(type(s) is dict and s.get('schema')=='cloudpath-local-command-report-v1'
                and s.get('status')=='EXIT_ZERO' and syscall.exact(s.get('returncode'),0)
                and s.get('interrupted_signals')==[] and 'wrapper_error' in s and s['wrapper_error'] is None,'WRAPPER_STATUS')
        require(s.get('script_sha256_before')==s.get('script_sha256_after')==SCRIPT_SHA256,'SCRIPT_HASH')
        require(s.get('console_sha256')==counter.sha(c) and syscall.exact(s.get('console_bytes'),len(c)),'CONSOLE_LINK')
        lines=c.splitlines()
        require(len(lines)==4 and lines[0]==b'[SOURCE BEFORE] 717' and lines[2]==b'[SOURCE AFTER] 717','SOURCE_LINES')
        require(syscall.exact(counter.decode(lines[1]),CALIBRATION),'CALIBRATION')
        require(syscall.exact(counter.decode(lines[3]),INTEGRATED),'INTEGRATED')
        return {'status':'HISTORICAL_INTEGRATED_EVIDENCE_CONSISTENT','product_gate':'OPEN','report_sha256':counter.sha(data)}
    except counter.EvidenceError:
        raise
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,NotImplementedError,zipfile.BadZipFile,RecursionError,EOFError,zlib.error):
        raise counter.EvidenceError('INVALID_REPORT') from None


def review(counter_report, syscall_report, integrated_report):
    evidence={
        'counter':_historical(counter_report,_COUNTER_REPORT,counter.validate_report,'HISTORICAL_COUNTER_EVIDENCE_CONSISTENT'),
        'syscall':_historical(syscall_report,_SYSCALL_REPORT,syscall.validate_report,'HISTORICAL_SYSCALL_EVIDENCE_CONSISTENT'),
        'integrated':_historical(integrated_report,INTEGRATED_REPORT,validate_integrated,'HISTORICAL_INTEGRATED_EVIDENCE_CONSISTENT')}
    return {'schema':'cloudpath-synthetic-boundary-closeout-v1',
            'status':'HISTORICAL_SYNTHETIC_REVIEW_COMPLETE' if all(v=='HISTORICAL_CONSISTENT_ONLY' for v in evidence.values()) else 'REVIEW_BLOCKED',
            'evidence':evidence,'current_runtime':'NOT_VERIFIED','open_requirements':list(OPEN),
            'actual_dispatch':False,'live_admission':'DENIED','product_gate':'OPEN','release_approval':'PENDING'}


def main():
    if len(sys.argv)!=4:
        print('Usage: python -m scripts.collector_boundary_closeout COUNTER.zip SYSCALL.zip INTEGRATED.zip');return 2
    try:
        data=[]
        for name in sys.argv[1:]:
            with Path(name).open('rb') as f:
                data.append(f.read(counter.MAX_BYTES+1))
        result=review(*data)
    except OSError:
        result=review(None,None,None)
    print(json.dumps(result,sort_keys=True));return 0 if result['status']=='HISTORICAL_SYNTHETIC_REVIEW_COMPLETE' else 2

if __name__=='__main__':
    raise SystemExit(main())
