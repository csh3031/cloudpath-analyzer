"""Offline consistency check for the H2f.5p synthetic strace QA report.
Not a trace runner, independent raw trace validation, signature or release gate.
"""
import io
import json
import sys
import zipfile
import zlib
from pathlib import Path
from scripts.collector_counter_evidence import EvidenceError, require, sha, decode, MAX_BYTES, NAMES

SCRIPT_SHA256 = '080fc1f40439b0822084e9e2e0f2708bab9aa88dd8654d6c5590839ee11b4420'
QA_SHA256 = '1ff06c87e64d564869e17da04b441f5035aa86328d3a7dc14ea2d222e9ec27be'
REPORT_FIELDS = {'schema', 'status', 'reason', 'product_gate', 'actual_aws', 'source_before', 'source_after', 'calibration', 'combined', 'raw_trace_exported', 'qa_sha256', 'strace_version'}
CALIBRATION = {'child_observed': True, 'file_open_and_unlink': True, 'loopback_socket_calls_observed': True, 'traced_processes': 2}
COMBINED = {'control_file_access_observed': True, 'existing_combined_probe': 'PASS', 'post_boundary_process_creation_calls': 0, 'post_boundary_selected_network_calls': 0, 'restricted_file_calls': {'allowed/read.bin': 'ALLOWED', 'allowed/write.bin': 'ALLOWED', 'outside/read.bin': 'DENIED', 'outside/write.bin': 'DENIED'}, 'traced_processes': 3}


def exact(actual, expected):
    """Strict type comparison: JSON true is not the integer 1."""
    if type(actual) is not type(expected):
        return False
    if type(expected) is dict:
        return actual.keys() == expected.keys() and all(exact(actual[k], v) for k, v in expected.items())
    return actual == expected


def validate_report(data):
    require(type(data) is bytes and 0 < len(data) <= MAX_BYTES, 'ZIP_SIZE')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries = z.infolist()
            require(len(entries) == 3 and {x.filename for x in entries} == NAMES, 'ZIP_MEMBERS')
            require(all(not x.is_dir() and 0 < x.file_size <= MAX_BYTES for x in entries) and sum(x.file_size for x in entries) <= MAX_BYTES, 'ZIP_MEMBER_SIZE')
            files = {x.filename: z.read(x) for x in entries}
        lines = files['SHA256SUMS'].decode('ascii').splitlines()
        require(len(lines) == 2 and set(lines) == {sha(files[n])+'  '+n for n in ('console.log','summary.json')}, 'REPORT_HASH')
        s, r = decode(files['summary.json']), decode(files['console.log'])
        require(type(s) is dict and type(r) is dict and r.keys() == REPORT_FIELDS, 'REPORT_SHAPE')
        require(s.get('schema') == 'cloudpath-local-command-report-v1' and s.get('status') == 'EXIT_ZERO' and exact(s.get('returncode'),0) and s.get('interrupted_signals') == [] and 'wrapper_error' in s and s['wrapper_error'] is None, 'WRAPPER_STATUS')
        require(s.get('script_sha256_before') == s.get('script_sha256_after') == SCRIPT_SHA256, 'SCRIPT_HASH')
        require(s.get('console_sha256') == sha(files['console.log']) and exact(s.get('console_bytes'),len(files['console.log'])), 'CONSOLE_LINK')
        require(r['schema'] == 'cloudpath-h2f5p-syscall-qa-v1' and r['status'] == 'SYSCALL_OBSERVATION_PARTIAL_PASS' and r['reason'] is None and r['product_gate'] == 'OPEN', 'QA_STATUS')
        require(r['actual_aws'] is False and r['raw_trace_exported'] is False, 'SCOPE_FLAG')
        require(r['qa_sha256'] == QA_SHA256 and r['strace_version'] == 'strace -- version 6.8', 'QA_IDENTITY')
        require(exact(r['source_before'],677) and exact(r['source_after'],677), 'SOURCE_COUNT')
        require(exact(r['calibration'],CALIBRATION), 'CALIBRATION')
        require(exact(r['combined'],COMBINED), 'COMBINED')
        return {'status':'HISTORICAL_SYSCALL_EVIDENCE_CONSISTENT','product_gate':'OPEN','report_sha256':sha(data),'scope':'aggregate consistency only; raw trace not revalidated'}
    except EvidenceError:
        raise
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,NotImplementedError,zipfile.BadZipFile,RecursionError,EOFError,zlib.error):
        raise EvidenceError('INVALID_REPORT') from None


def main():
    if len(sys.argv) != 2:
        print('Usage: python -m scripts.collector_syscall_evidence REPORT.zip'); return 2
    try:
        with Path(sys.argv[1]).open('rb') as f:
            data = f.read(MAX_BYTES+1)
        print(json.dumps(validate_report(data),sort_keys=True));return 0
    except (OSError,EvidenceError) as exc:
        print(json.dumps({'status':'NOT_VERIFIED','reason':str(exc) if isinstance(exc,EvidenceError) else 'READ_FAILED','product_gate':'OPEN'}));return 2

if __name__ == '__main__':
    raise SystemExit(main())
