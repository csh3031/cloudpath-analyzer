"""Compare submitted historical CNI hook records for a single Service hairpin."""

from ipaddress import IPv4Address

from backend.aws.eks_pod_evidence import UID, rows
from backend.aws.peering_evidence import _timestamp
from backend.aws.policy_evidence import _port


_HOOKS = (
    ('SOURCE_NETWORK_POLICY_EGRESS', 'POD_EGRESS', 'BEFORE_DNAT_SNAT'),
    ('DESTINATION_NETWORK_POLICY_INGRESS', 'POD_INGRESS', 'AFTER_DNAT_SNAT'),
)
_SCOPE = {'complete', 'collected_at', 'node_uid', 'pod_uid', 'service_uid', 'primary_veth_attached',
          'agent_ready', 'policy_enabled', 'policy_endpoints', 'events'}
_EVENT = {'hook', 'translation_phase', 'timestamp', 'verdict', 'protocol', 'source_ip', 'source_port',
          'destination_ip', 'destination_port', 'policy_endpoint_uids'}
_TUPLE = ('source_ip', 'source_port', 'destination_ip', 'destination_port')
_WINDOW = 300
_MAX_EVENTS = 64


def _uid(value):
    return isinstance(value, str) and UID.fullmatch(value) is not None


def _policy_endpoints(records):
    endpoints = {}
    ids = set()
    for record in rows(records):
        keys = {'policy_uid', 'pod_uid', 'endpoint_uid'}
        if (record.keys() != keys or not all(_uid(record[key]) for key in keys)
                or record['policy_uid'] in endpoints or record['endpoint_uid'] in ids):
            raise ValueError('Invalid Service CNI PolicyEndpoint evidence')
        endpoints[record['policy_uid']] = record
        ids.add(record['endpoint_uid'])
    return endpoints


def _validate_events(records):
    events = rows(records)
    if len(events) > _MAX_EVENTS:
        raise ValueError('Too many Service CNI events')
    validated = []
    for event in events:
        if event.keys() != _EVENT:
            raise ValueError('Invalid Service CNI event')
        endpoints = event['policy_endpoint_uids']
        if (event['hook'] not in ('POD_EGRESS', 'POD_INGRESS')
                or event['translation_phase'] not in ('BEFORE_DNAT_SNAT', 'AFTER_DNAT_SNAT')
                or event['verdict'] not in ('ACCEPT', 'DENY') or event['protocol'] != 'TCP'
                or not all(isinstance(event[key], str) and len(event[key]) <= 15
                           and str(IPv4Address(event[key])) == event[key] for key in ('source_ip', 'destination_ip'))
                or not _port(event['source_port']) or not _port(event['destination_port'])
                or not isinstance(endpoints, list) or len(endpoints) > 300
                or not all(_uid(uid) for uid in endpoints) or len(set(endpoints)) != len(endpoints)):
            raise ValueError('Invalid Service CNI event')
        validated.append((_timestamp(event['timestamp']), event))
    return validated


def compare_hairpin_hooks(document, *, pod_uid, node_uid, service_uid, timestamps, tuples, selections):
    """Check one asserted hook profile without guessing a current policy verdict."""
    result = dict(status='UNKNOWN', reason=None, findings=[], scope='SUBMITTED_HISTORICAL_CNI_HOOKS',
                  current_enforcement='NOT_VERIFIED', live_observation=False)
    if not isinstance(document, dict) or document.keys() != _SCOPE:
        return dict(result, reason='SERVICE_CNI_HOOK_INVALID')
    expected = dict(pod_uid=pod_uid, node_uid=node_uid, service_uid=service_uid)
    if any(document[key] != value for key, value in expected.items()):
        return dict(result, reason='SERVICE_CNI_HOOK_SCOPE_MISMATCH')
    if document['complete'] is not True:
        return dict(result, reason='SERVICE_CNI_HOOK_INCOMPLETE')
    if not all(document[key] is True for key in ('primary_veth_attached', 'agent_ready', 'policy_enabled')):
        return dict(result, reason='SERVICE_CNI_HOOK_ATTACHMENT_UNCONFIRMED')
    try:
        collected = _timestamp(document['collected_at'])
        endpoints = _policy_endpoints(document['policy_endpoints'])
        events = _validate_events(document['events'])
    except (ValueError, OverflowError):
        return dict(result, reason='SERVICE_CNI_HOOK_INVALID')
    times = (*timestamps, collected)
    if (max(times) - min(times)).total_seconds() > _WINDOW:
        return dict(result, reason='SERVICE_CNI_HOOK_TIME_GAP')
    for (stage, hook, translation_phase), scoped_tuple, selection in zip(_HOOKS, tuples, selections):
        finding = dict(stage=stage, hook=hook, translation_phase=translation_phase,
                       status='UNKNOWN', reason=None, historical_verdict=None, matched_events=0)
        result['findings'].append(finding)
        if selection is None:
            finding['reason'] = 'SERVICE_CNI_HOOK_POLICY_SELECTION_UNCONFIRMED'
            continue
        if not selection:
            finding.update(status='NOT_APPLICABLE', reason='NO_POLICY_ISOLATION')
            continue
        matched_endpoints = {record['endpoint_uid'] for policy in selection
                             if (record := endpoints.get(policy)) is not None and record['pod_uid'] == pod_uid}
        if len(matched_endpoints) != len(selection):
            finding['reason'] = 'SERVICE_CNI_HOOK_POLICY_ENDPOINT_MISMATCH'
            continue
        matched = [event['verdict'] for observed, event in events
                   if event['hook'] == hook and event['translation_phase'] == translation_phase
                   and all(event[key] == scoped_tuple[key] for key in _TUPLE)
                   and set(event['policy_endpoint_uids']) == matched_endpoints
                   and observed <= collected
                   and (max(*times, observed) - min(*times, observed)).total_seconds() <= _WINDOW]
        finding['matched_events'] = len(matched)
        verdicts = set(matched)
        if len(verdicts) == 1:
            finding.update(status='MATCHED_HISTORICAL_EVENT', reason='SERVICE_CNI_HOOK_TUPLE_MATCH',
                           historical_verdict=verdicts.pop())
        else:
            finding['reason'] = ('SERVICE_CNI_HOOK_CONFLICT' if verdicts else 'SERVICE_CNI_HOOK_NO_MATCH')
    findings = {row['status'] for row in result['findings']}
    if findings == {'NOT_APPLICABLE'}:
        return dict(result, status='NOT_APPLICABLE', reason='NO_POLICY_ISOLATION')
    if 'UNKNOWN' in findings:
        return dict(result, reason='SERVICE_CNI_HOOK_DIRECTION_UNRESOLVED')
    return dict(result, status='MATCHED_HISTORICAL_EVENT', reason='SERVICE_CNI_HOOK_TUPLE_MATCH')
