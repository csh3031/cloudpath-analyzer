"""Offline synthetic page orchestration; no real adapter, IO or authorization.
The private result is not a snapshot and must not be shared as audit evidence.
"""
from scripts.collector_plan import PlanError, validate_plan, _require, _shape
from scripts.collector_mock_run import simulate
from scripts.collector_mock_projection import project_mock_page, _parse, MAX_BYTES
from backend.aws.snapshot import OPERATIONS

MAX_FIXTURE_PAGES = 90
MAX_FIXTURE_BYTES = 2 * 1024 * 1024
MAX_RUN_NODES = 32768
PRIMARY = {
    'Vpcs': 'VpcId', 'Subnets': 'SubnetId', 'RouteTables': 'RouteTableId',
    'InternetGateways': 'InternetGatewayId', 'NatGateways': 'NatGatewayId',
    'SecurityGroups': 'GroupId', 'NetworkAcls': 'NetworkAclId',
    'Reservations': 'InstanceId', 'NetworkInterfaces': 'NetworkInterfaceId',
}


def _identities(group, rows):
    values = [i for r in rows for i in r['Instances']] if group == 'Reservations' else rows
    key = PRIMARY[group]
    _require(all(key in row for row in values), 'MISSING_RESOURCE_ID')
    return [row[key] for row in values]


def simulate_projected(plan, receipt, identity, start, fixtures):
    """Replay a synthetic schedule, then consume only its reached successful pages.

    Projection failures truncate the hypothetical trace at that page. No real
    dispatch occurred, including in the schedule calculation. Only an operation
    with consistent terminal pagination and unique identities commits private rows.
    Other operations remain UNKNOWN. No plan digest or raw response in shareable audit.
    """
    p = validate_plan(plan)
    _require(type(fixtures) is dict and len(fixtures) <= len(p['operations'])
             and all(type(k) is str and k in p['operations'] for k in fixtures), 'INVALID_PIPELINE_FIXTURES')
    count = size = 0
    schedule = {}
    for op, pages in fixtures.items():
        _require(type(pages) is list and len(pages) <= MAX_FIXTURE_PAGES, 'INVALID_PIPELINE_FIXTURES')
        count += len(pages)
        _require(count <= MAX_FIXTURE_PAGES, 'PIPELINE_FIXTURE_LIMIT')
        schedule[op] = []
        for page in pages:
            _shape(page, frozenset(('outcome','elapsed_ms','cancelled','raw')), 'INVALID_PIPELINE_PAGE')
            raw = page['raw']
            _require(raw is None or (type(raw) is bytes and len(raw) <= MAX_BYTES), 'INVALID_PIPELINE_RAW')
            size += len(raw) if raw is not None else 0
            _require(size <= MAX_FIXTURE_BYTES, 'PIPELINE_FIXTURE_LIMIT')
            schedule[op].append({k:page[k] for k in ('outcome','elapsed_ms','cancelled')})
    trace = simulate(p, receipt, identity, start, schedule)
    indices = {op:0 for op in p['operations']}
    staged, seen_ids, seen_tokens = {}, {}, {}
    complete = {}
    results = {op:'UNKNOWN' for op in p['operations']}
    events = []
    nodes = 0
    stop = trace['stop']
    for e in trace['events']:
        op = e['operation']; idx = indices[op]; indices[op] += 1
        raw = fixtures[op][idx]['raw']
        event = dict(e)
        if e['outcome'] in ('MORE','DONE'):
            try:
                projection = project_mock_page(p, op, raw)
                audit = projection['mock_audit']
                _require(audit['continuation_present'] == (e['outcome']=='MORE'), 'CONTINUATION_MISMATCH')
                group = OPERATIONS[op][0]
                rows = projection['private_projection'][group]
                ids = _identities(group, rows)
                prior = seen_ids.setdefault(op, set())
                _require(len(ids)==len(set(ids)) and not prior.intersection(ids), 'DUPLICATE_RESOURCE_ID')
                if audit['continuation_present']:
                    token = _parse(raw)['NextToken']
                    tokens = seen_tokens.setdefault(op, set())
                    _require(token not in tokens, 'REPEATED_CONTINUATION')
                    tokens.add(token)
                nodes += audit['projected_nodes']
                _require(nodes <= MAX_RUN_NODES, 'PIPELINE_NODE_LIMIT')
                prior.update(ids)
                bucket = staged.setdefault(op, [])
                bucket.extend(rows)
                if group == 'Vpcs':
                    _require(len(bucket)<=1, 'RESPONSE_SCOPE_MISMATCH')
                if e['outcome']=='DONE':
                    _require(idx+1==len(fixtures[op]), 'SURPLUS_PAGE')
                    complete[group] = bucket
                    results[op] = 'MOCK_COMPLETE'
                event.update(rows=audit['rows'], discarded_fields=audit['discarded_fields'],
                             projected_nodes=audit['projected_nodes'], continuation_present=audit['continuation_present'])
            except PlanError as exc:
                stop = str(exc)
                event['outcome'] = 'PROJECTION_REJECTED'
                event['reason'] = stop
                events.append(event)
                break
        events.append(event)
    return {'schema':'cloudpath-collector-mock-pipeline-v1','mode':'MOCK_ONLY',
            'private_projection':complete,
            'mock_audit':{'mode':'MOCK_ONLY','attempts':len(events),'events':events,'results':results,
                          'stop':stop,'actual_dispatch':False,'security_measurements':'NOT_PERFORMED'}}
