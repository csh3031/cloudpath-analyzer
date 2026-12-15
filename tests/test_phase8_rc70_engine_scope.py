"""Boundary checks for the timestamp shared by the LB, tasks and database."""

from datetime import timedelta

import pytest

from backend.aws.peering_evidence import _timestamp
from backend.aws.prefix_list_evidence import FORMAT
from test_h3_h4_ecs_rds_targets import fixture
from test_h3_h4_rc37_managed_service_paths import outcomes
from test_h3_h4_workspace import encode, identity, workspace


def prefix_scope(docs, elapsed, *, complete=True, bind=True):
    inventory = docs['inventory']
    inventory_identity = identity('sha256-aws-v2', encode(inventory))
    when = _timestamp(docs['database_targets']['targets'][0]['observation']['resolved_at'])
    docs['prefix_list'] = dict(
        format=FORMAT, inventory_identity=inventory_identity if bind else 'different',
        region=inventory['region'], collected_at=(when + timedelta(seconds=elapsed)).isoformat(),
        prefix_lists=[dict(id='pl-11111111', kind='CUSTOMER_MANAGED', address_family='IPv4',
                           state='create-complete', version_before=2, version_after=2, entries_version=2,
                           complete=complete, entries=['10.0.0.0/16'])],
    )
    docs['database_targets']['targets'][0]['observation']['ttl_seconds'] = 30


@pytest.mark.parametrize('kind', ['alb', 'nlb'])
@pytest.mark.parametrize('elapsed', [29, 30, 31])
def test_bound_prefix_list_participates_in_dns_time_scope(workspace, kind, elapsed):
    values, docs = fixture(kind)
    prefix_scope(docs, elapsed)
    single, grouped, _ = outcomes(workspace, kind, values, docs)
    database = single['component_evidence']['database']
    evidence = database['prefix_list_evidence']
    assert evidence['status'] == 'NORMALIZED_EVIDENCE_CANDIDATE'
    assert evidence['lists'][0]['status'] == 'ENTRIES_CANDIDATE'
    assert database['destination_endpoint']
    branch = grouped['result']['branches'][0]
    if elapsed < 30:
        assert single['result']['binding_status'] == 'CORRELATED_TASK_ENI'
        assert branch['reason'] != 'RDS_DNS_TIME_SCOPE_UNCONFIRMED'
    else:
        assert single['view']['request']['first_stop'] == branch['reason'] == 'RDS_DNS_TIME_SCOPE_UNCONFIRMED'
        assert single['view']['response']['status'] == 'NOT_EVALUATED'
        assert all(row['evaluation_mode'] == 'INDEPENDENT_CHECK' for row in single['view']['request']['checks'])
        if kind == 'alb':
            assert grouped['result']['branches'][1]['binding_status'] == 'CORRELATED_TASK_ENI'


@pytest.mark.parametrize('source', ['incomplete', 'unbound'])
def test_unresolved_prefix_list_does_not_shift_compared_time(workspace, source):
    values, docs = fixture()
    prefix_scope(docs, 31, complete=source != 'incomplete', bind=source != 'unbound')
    single, grouped, _ = outcomes(workspace, 'alb', values, docs)
    assert single['component_evidence']['database']['prefix_list_evidence']['lists'][0]['status'] == 'UNKNOWN'
    assert single['result']['binding_status'] == grouped['result']['branches'][0]['binding_status'] == 'CORRELATED_TASK_ENI'
