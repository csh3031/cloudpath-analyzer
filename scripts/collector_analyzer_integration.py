"""Offline integration pilot; no live SDK calls or observed-inventory import.

The fixture is owned by the caller during the transaction. A trusted launcher
is required for the broker connection. Confirmation is a byte binding, not
operator authentication. Only a synthetic aggregate leaves this module.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import selectors
import signal
import time
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timezone
from backend.aws import snapshot
from backend.analyzer.network_graph_analyzer import analyze_network_graph
from scripts import collector_adapter_contract as adapter, collector_offline_execution as execution
from scripts.collector_mock_pipeline import simulate_projected
from scripts.collector_mock_process import _environment, _unique
from scripts.collector_plan import PlanError, _require, validate_plan

MAX_SNAPSHOT = 256 * 1024
MAX_REPLY = 4096
TIMEOUT = 5


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _summary(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_SNAPSHOT, 'INTEGRATION_SIZE')
    resources, _, meta = snapshot.load_aws_snapshot(raw, name='synthetic-only.json')
    _require(meta['analysis_restricted'] is True, 'INTEGRATION_RESTRICTION')
    graph = analyze_network_graph(resources)
    _require(all(edge['packet_traversable'] is False for edge in graph['edges']), 'INTEGRATION_GRAPH')
    # Match existing AWS web input: exclude inferred main route-table nodes.
    synthetic = {n['id'] for n in graph['nodes'] if n.get('synthetic')}
    edges = [e for e in graph['edges'] if e['source'] not in synthetic and e['target'] not in synthetic]
    return dict(resources=len(resources), nodes=len(graph['nodes'])-len(synthetic), edges=len(edges),
                issues=len(graph['issues']), analysis_restricted=True,
                evidence_kind='SYNTHETIC_ONLY', observed_inventory=False,
                packet_observation=False)


def _summary_input(plan, started_at, inventory):
    _require(set(inventory) == set(snapshot.SCHEMAS), 'INTEGRATION_INCOMPLETE_INVENTORY')
    # Legacy v1 loader input, kept within the synthetic analysis process.
    return _encode(dict(format=snapshot.FORMAT, region=plan['region'], vpc_id=plan['vpc_id'],
                        collected_at=datetime.fromtimestamp(started_at, timezone.utc).isoformat(),
                        inventory=inventory))


def _prepare(scope, confirmed_scope, fixture):
    reviewed = adapter.review_result(scope, confirmed_scope, fixture)
    p = validate_plan(fixture['plan'])
    _require(set(p['operations']) == set(snapshot.OPERATIONS), 'INTEGRATION_INCOMPLETE_SCOPE')
    pages = {op: [{k: page[k] for k in ('outcome','elapsed_ms','cancelled','raw')}
                  for page in entries] for op, entries in fixture['fixtures'].items()}
    projected = simulate_projected(p, fixture['receipt'], fixture['identity'], fixture['start'], pages)
    audit = projected['mock_audit']
    _require(audit['stop'] is None and all(v == 'MOCK_COMPLETE' for v in audit['results'].values()),
             'INTEGRATION_INCOMPLETE_RESULT')
    raw = _summary_input(p, fixture['start'], projected['private_projection'])
    summary = _summary(raw)
    confirmation = _digest(_encode(dict(domain='OFFLINE_ANALYZER_PREVIEW_V1',
        scope=confirmed_scope, result=reviewed['result_sha256'], snapshot=_digest(raw))))
    return raw, reviewed, summary, confirmation


def preview(scope, confirmed_scope, fixture):
    """Local private preview; never constitutes approval or observed inventory."""
    _, _, summary, confirmation = _prepare(scope, confirmed_scope, fixture)
    return dict(status='SYNTHETIC_PREVIEW_NOT_APPROVAL', confirmation=confirmation,
                summary=summary, actual_dispatch=False, live_admission='DENIED')


def _worker_path():
    return Path(__file__).resolve().with_name('collector_analyzer_integration_worker.py')


def _capture_child(raw, scratch, cancelled):
    """Bounded local pipes and active cancellation for the fixed trusted child.

    A private process group is signalled before the leader is reaped. This is
    not a cgroup, a general sandbox, or proof against escaping descendants.
    """
    _require(sys.platform.startswith('linux') and hasattr(os, 'waitid'),
             'INTEGRATION_LINUX_REQUIRED')
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_SNAPSHOT, 'INTEGRATION_SIZE')
    _require(type(cancelled) is threading.Event and not cancelled.is_set(),
             'INTEGRATION_CANCELLED')
    _require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, 'INTEGRATION_CHILD_OWNER_REQUIRED')
    deadline = time.monotonic() + TIMEOUT
    argv = [sys.executable, '-I', '-S', '-B', str(_worker_path())]
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, cwd=scratch, env=_environment(scratch),
                         close_fds=True, shell=False, start_new_session=True, bufsize=0)
    output = bytearray()
    sent = 0
    try:
        with selectors.DefaultSelector() as selector:
            for stream, events, label in (
                (p.stdin, selectors.EVENT_WRITE, 'input'),
                (p.stdout, selectors.EVENT_READ, 'output'),
                (p.stderr, selectors.EVENT_READ, 'error'),
            ):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, events, label)

            def close(stream):
                selector.unregister(stream)
                stream.close()

            while selector.get_map():
                _require(not cancelled.is_set(), 'INTEGRATION_CANCELLED')
                remaining = deadline - time.monotonic()
                _require(remaining > 0, 'INTEGRATION_CHILD_TIMEOUT')
                for key, _ in selector.select(min(remaining, 0.05)):
                    stream = key.fileobj
                    try:
                        if key.data == 'input':
                            sent += os.write(stream.fileno(), raw[sent:sent+16384])
                            if sent == len(raw):
                                close(stream)
                        else:
                            # Read only up to the remaining output budget + one.
                            limit = 1 if key.data == 'error' else MAX_REPLY + 1 - len(output)
                            chunk = os.read(stream.fileno(), min(4096, limit))
                            if not chunk:
                                close(stream)
                            elif key.data == 'error':
                                raise PlanError('INTEGRATION_CHILD_STDERR')
                            else:
                                output.extend(chunk)
                                _require(len(output) <= MAX_REPLY, 'INTEGRATION_CHILD_OUTPUT_LIMIT')
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        raise PlanError('INTEGRATION_CHILD_INPUT_REJECTED') from None

            _require(sent == len(raw), 'INTEGRATION_CHILD_INPUT_REJECTED')
            # Observe exit without reaping the leader or releasing its PID.
            while True:
                _require(not cancelled.is_set(), 'INTEGRATION_CANCELLED')
                remaining = deadline - time.monotonic()
                _require(remaining > 0, 'INTEGRATION_CHILD_TIMEOUT')
                if os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                    break
                cancelled.wait(min(remaining, 0.05))
    finally:
        # The child was launched with its own session/process group. Never
        # signal a caller-selected group or a PID that we already reaped.
        try:
            # If a host-wide reaper already took the leader, do not signal
            # a group using a potentially recycled identifier.
            try:
                os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                raise PlanError('INTEGRATION_CHILD_OWNERSHIP_LOST') from None
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        finally:
            for stream in (p.stdin, p.stdout, p.stderr):
                stream.close()
            p.wait(timeout=2)
    _require(not cancelled.is_set(), 'INTEGRATION_CANCELLED')
    return subprocess.CompletedProcess(argv, p.returncode, bytes(output), b'')


def _run_child(raw, expected, cancelled=None):
    # Fixed trusted child only. No snapshot file is created.
    if cancelled is None:
        cancelled = threading.Event()
    with tempfile.TemporaryDirectory(prefix='cp-integration-') as scratch:
        _require(Path(scratch).stat().st_mode & 0o777 == 0o700, 'INTEGRATION_SCRATCH')
        p = _capture_child(raw, scratch, cancelled)
        _require(p.returncode == 0 and p.stderr == b'' and 0 < len(p.stdout) <= MAX_REPLY,
                 'INTEGRATION_CHILD_FAILED')
        response = json.loads(p.stdout, object_pairs_hook=_unique)
        _require(_encode(response) == _encode(expected), 'INTEGRATION_CHILD_MISMATCH')
        _require(not list(Path(scratch).iterdir()), 'INTEGRATION_SCRATCH_NOT_EMPTY')
    _require(not Path(scratch).exists(), 'INTEGRATION_SCRATCH_REMAINS')
    return response


def _out(status, reply='NOT_ATTEMPTED', summary=None):
    return dict(status=status, authority_reply=reply, summary=summary,
                actual_dispatch=False, observed_inventory=False, retry_permitted=False,
                production_deployment='NOT_PERFORMED', live_admission='DENIED',
                release_approval='PENDING', process_tree='NOT_VERIFIED',
                credential_erasure='NOT_VERIFIED')


def execute_and_analyze(scope, confirmed_scope, fixture, confirmation, conn, *, authority_uid, cancelled):
    """One-shot offline transaction; no publication if any checkpoint fails.

    Cancellation is a local Event observed while the fixed child runs, not
    durable post-consume revocation. Private process-group cleanup does not
    prove descendant containment or OS isolation. No retry after consume.
    """
    reply = 'NOT_ATTEMPTED'
    try:
        if type(cancelled) is not threading.Event or cancelled.is_set():
            return _out('INTEGRATION_CANCELLED_OR_INVALID')
        if os.geteuid() == 0:
            return _out('INTEGRATION_NONROOT_REQUIRED')
        try:
            raw, reviewed, expected, digest = _prepare(scope, confirmed_scope, fixture)
            _require(type(confirmation) is str and confirmation == digest, 'INTEGRATION_CONFIRMATION')
        except Exception:
            return _out('INTEGRATION_PREVIEW_REJECTED')
        if cancelled.is_set():
            return _out('INTEGRATION_CANCELLED_OR_INVALID')
        reply = 'UNCERTAIN'
        result = execution.execute(scope, confirmed_scope, fixture, conn, authority_uid=authority_uid)
        reply = result['authority_reply']
        if result['status'] != 'OFFLINE_CONSUMED_RESULT_REVIEWED' or reply != 'CONSUMED' or result['result'] != reviewed:
            return _out('INTEGRATION_CONSUMPTION_OR_RESULT_REJECTED', reply)
        if cancelled.is_set():
            return _out('INTEGRATION_CANCELLED_AFTER_CONSUME', reply)
        try:
            summary = _run_child(raw, expected, cancelled)
        except Exception:
            if cancelled.is_set():
                return _out('INTEGRATION_CANCELLED_AFTER_CONSUME', reply)
            return _out('INTEGRATION_CHILD_OR_CLEANUP_REJECTED', reply)
        if cancelled.is_set():
            return _out('INTEGRATION_CANCELLED_AFTER_CONSUME', reply)
        return _out('OFFLINE_SYNTHETIC_ANALYZER_SUMMARY', reply, summary)
    except Exception:
        return _out('INTEGRATION_FAILED_CLOSED', reply)
    finally:
        if type(conn) is socket.socket:
            conn.close()
