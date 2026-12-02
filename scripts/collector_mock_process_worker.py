"""Fixed, synthetic-only process probe. No CLI options or external data."""
import json
import os
from pathlib import Path
import sys


def main():
    if len(sys.argv) != 1 or not sys.platform.startswith('linux') or os.geteuid() == 0:
        return 2
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        return 2
    # Only the trusted source tree is added; no inherited PYTHONPATH/site hooks.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts.collector_mock_process import _environment, _ENV_KEYS
    from scripts.collector_plan import SCHEMA, plan_digest, record_mock_approval
    from scripts.collector_mock_admission import MockAdmission, verify_mock_audit
    cwd = Path.cwd()
    # CPython may coerce LC_CTYPE even with a deliberately minimal environment.
    actual = dict(os.environ)
    if actual.get('LC_CTYPE') == 'C.UTF-8':
        actual.pop('LC_CTYPE')
    allowed = set(actual) == _ENV_KEYS and actual == _environment(cwd)
    scratch = cwd.stat().st_mode & 0o777 == 0o700 and cwd.stat().st_uid == os.geteuid()
    eof = sys.stdin.buffer.read(1) == b''
    if not (allowed and scratch and eof):
        return 2
    op = 'describe-vpcs'; vpc = 'vpc-00000000'
    plan = dict(schema=SCHEMA, mode='MOCK_ONLY', account='000000000000', partition='aws',
                region='us-east-1', vpc_id=vpc, operations=[op], max_attempts=1, expires_at=1100)
    approval = record_mock_approval(plan, plan_digest(plan), 1000)
    identity = dict(mode='MOCK_ONLY', account=plan['account'], partition='aws', region=plan['region'])
    fixture = {op: [dict(outcome='DONE', elapsed_ms=1, cancelled=False,
                         raw=json.dumps({'Vpcs': [{'VpcId': vpc}]}).encode())]}
    audit = MockAdmission(plan, approval, identity, 1000).run(fixture)['mock_audit']
    verified = verify_mock_audit(plan, approval, identity, 1000, audit)
    checks = dict(isolated_python=True, no_site=True, environment_allowlisted=allowed,
                  scratch_cwd=scratch, stdin_eof=eof,
                  mock_complete=audit['results'] == {op: 'MOCK_COMPLETE'} and audit['stop'] is None,
                  audit_consistent=verified['status'] == 'CONSISTENT_MOCK_AUDIT')
    print(json.dumps(dict(schema='cloudpath-synthetic-child-v1', pid=os.getpid(),
                          ppid=os.getppid(), checks=checks, attempts=audit['attempts']),
                     sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    try:
        code = main()
    except Exception:
        code = 2
    sys.exit(code)
