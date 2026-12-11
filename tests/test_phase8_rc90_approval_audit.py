from concurrent.futures import ThreadPoolExecutor
import os
import sqlite3

import pytest

from scripts import collector_approval_authority as authority

JOB = 'a' * 64


@pytest.fixture
def state(tmp_path):
    root = tmp_path / 'authority'
    root.mkdir(mode=0o700)
    uids = [uid for uid in range(23100, 23104) if uid != os.geteuid()][:3]
    return root, dict(zip(authority.ROLES, uids, strict=True))


def do(state, role, action, *, required=True, job=JOB):
    root, roles = state
    return authority.transition(root, roles, roles[role], authority.request_bytes(action, job),
                                require_audit=required)


def events(state):
    return authority.audit_snapshot(*state, JOB)['events']


def edit(state, sql):
    path = state[0] / 'authority.sqlite3'
    database = sqlite3.connect(path, isolation_level=None)
    try:
        database.execute(sql)
    finally:
        database.close()


def test_consumed_and_cancelled_history_is_scoped_and_ordered(state):
    authority.initialize(*state, audited=True)
    for role, action, want in (('operator','ISSUE','READY'), ('worker','CONSUME','CONSUMED'),
                               ('worker','CHECK_ACTIVE','ACTIVE'), ('operator','CANCEL','REVOKED'),
                               ('worker','CHECK_ACTIVE','DENIED')):
        assert do(state, role, action) == want
    proof = authority.audit_snapshot(*state, JOB)
    assert proof['state'] == 'REVOKED' and proof['scope_sha256'] == authority.plan_digest(JOB)
    assert [(r['sequence'], r['action'], r['status']) for r in proof['events']] == [
        (1,'ISSUE','READY'), (2,'CONSUME','CONSUMED'), (3,'CANCEL','REVOKED')]
    for row in proof['events']:
        assert set(row) == {'sequence','action','status','utc_seconds'} and row['utc_seconds'] > 0


def test_preconsumption_revocation_has_no_consumption_row(state):
    authority.initialize(*state, audited=True)
    assert do(state,'analyzer','ISSUE') == 'DENIED'
    assert do(state,'operator','ISSUE') == 'READY'
    assert do(state,'operator','REVOKE') == 'REVOKED'
    assert do(state,'worker','CONSUME') == 'DENIED'
    assert [event['action'] for event in events(state)] == ['ISSUE','REVOKE']


def test_legacy_state_retains_behavior_without_fabricated_history(state):
    authority.initialize(*state)
    assert do(state,'operator','ISSUE') == 'DENIED'
    assert do(state,'operator','ISSUE',required=False) == 'READY'
    assert do(state,'worker','CONSUME') == 'DENIED'
    assert do(state,'worker','CONSUME',required=False) == 'CONSUMED'
    with pytest.raises(ValueError, match='approval audit unavailable'):
        events(state)


@pytest.mark.parametrize('role,action,predecessors,want', (
    ('operator','ISSUE',(), 'READY'),
    ('worker','CONSUME',(('operator','ISSUE','READY'),), 'CONSUMED'),
    ('operator','REVOKE',(('operator','ISSUE','READY'),), 'REVOKED'),
    ('operator','CANCEL',(('operator','ISSUE','READY'),('worker','CONSUME','CONSUMED')), 'REVOKED'),
))
def test_audit_write_failure_rolls_back_the_approval_change(state, role, action, predecessors, want):
    authority.initialize(*state, audited=True)
    for before_role, before_action, before_status in predecessors:
        assert do(state,before_role,before_action) == before_status
    before = authority.audit_snapshot(*state, JOB)
    edit(state,"CREATE TRIGGER failed_write BEFORE INSERT ON approval_audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
    assert do(state,role,action) == 'DENIED'
    assert authority.audit_snapshot(*state, JOB) == before
    edit(state,'DROP TRIGGER failed_write')
    assert do(state,role,action) == want


@pytest.mark.parametrize('change', ('DELETE FROM approval_audit WHERE sequence=1',
                                    "UPDATE approval_audit SET status='REVOKED' WHERE sequence=1"))
def test_inconsistent_history_denies_active_check_and_replay(state, change):
    authority.initialize(*state, audited=True)
    assert do(state,'operator','ISSUE') == 'READY'
    assert do(state,'worker','CONSUME') == 'CONSUMED'
    edit(state,change)
    assert do(state,'worker','CHECK_ACTIVE') == 'DENIED'
    assert do(state,'operator','ISSUE') == 'DENIED'
    with pytest.raises(ValueError, match='approval audit inconsistent'):
        events(state)


def test_audited_listener_rejects_missing_audit_table(state):
    authority.initialize(*state, audited=True)
    assert do(state,'operator','ISSUE') == 'READY'
    edit(state,'DROP TABLE approval_audit')
    assert do(state,'worker','CONSUME') == 'DENIED'


def test_concurrent_consumption_commits_one_event(state):
    authority.initialize(*state, audited=True)
    assert do(state,'operator','ISSUE') == 'READY'
    with ThreadPoolExecutor(2) as workers:
        replies = tuple(workers.map(lambda _:do(state,'worker','CONSUME'),range(2)))
    assert sorted(replies) == ['CONSUMED','DENIED']
    assert [event['action'] for event in events(state)] == ['ISSUE','CONSUME']


def test_audited_store_also_records_state_changes_from_legacy_caller(state):
    authority.initialize(*state, audited=True)
    assert do(state,'operator','ISSUE',required=False) == 'READY'
    assert len(events(state)) == 1


def test_audit_snapshot_isolated_by_job_and_validated_roles(state):
    authority.initialize(*state, audited=True)
    assert do(state,'operator','ISSUE',job='b'*64) == 'READY'
    assert events(state) == []
    root, roles = state
    with pytest.raises(ValueError, match='approval audit unavailable'):
        authority.audit_snapshot(root,{**roles,'worker':23209},JOB)
