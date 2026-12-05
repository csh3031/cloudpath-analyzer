"""Bounded offline, explicitly hypothetical direct-session projection.

Use the existing session engine for attachment and policy evaluation. Revalidate
any Plan copy under the ordinary direct-session gate. Keep the original model
and eligibility independent of the hypothetical result.
"""
import copy
import hashlib
import json
from dataclasses import replace
from backend.iac.plan_hypothesis import project_plan_addresses
from backend.iac.prediction_domain import _evaluate_domain, MAX_ITEMS
from backend.iac.session_projection import (SESSION_FIELDS, FLAGS, _selected, _summary,
                                            evaluate_projected_session)
from backend.models.diagnostics import CommunicationScenario
from backend.iac.resource_address import resource_kind


def evaluate_hypothetical_session(loaded, request, *, plan_raw=None):
    if not isinstance(request, dict) or set(request) not in ({'domain', 'session'}, {'domains', 'session'}):
        raise ValueError('Invalid hypothetical session request')
    q = request['session']
    if not isinstance(q, dict) or set(q) != SESSION_FIELDS:
        raise ValueError('Invalid session fields')
    sa, da = q['source_resource'], q['destination_resource']
    if any(not isinstance(x, str) or not 0 < len(x) <= 1000 for x in (sa, da)) or sa == da:
        raise ValueError('Invalid endpoint addresses')
    if q['protocol'] not in ('tcp', 'udp') or any(type(q[k]) is not int or not 1 <= q[k] <= 65535 for k in ('source_port', 'destination_port')) or any(type(q[k]) is not bool for k in FLAGS):
        raise ValueError('Invalid session parameters')
    rs, identity, snapshot = loaded
    dual = 'domains' in request
    terms = request['domains'] if dual else [request['domain']]
    if not isinstance(terms, list) or len(terms) != (2 if dual else 1):
        raise ValueError('Invalid hypothesis count')
    domains = [_evaluate_domain(loaded, term)[0] for term in terms]
    if dual and {d['resource'] for d in domains} != {sa, da}:
        raise ValueError('Hypotheses must name distinct session endpoints')
    domain = domains[0]
    plan_overlay = plan_raw is not None
    if plan_overlay and domain['source'] != 'TERRAFORM_PLAN_JSON':
        raise ValueError('Explicit Plan hypothesis requires Plan source')
    out = {'schema': 'cloudpath-hypothetical-session-v2' if dual else 'cloudpath-hypothetical-session-v1', 'base_identity': identity,
           'request_sha256': hashlib.sha256(json.dumps(request, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
           **({'domains': domains} if dual else {'domain': domain}), 'status': 'NOT_EVALUATED', 'reason': None,
           'hypothetical_session': None, 'original_model_changed': False,
           'live_observation': False, 'allocation_status': 'NOT_VERIFIED',
           'connectivity_status': 'NOT_EVALUATED', 'feasible_predicate': 'UNKNOWN',
           'policy_source': 'EXISTING_STATIC_SESSION_ENGINE', 'assumptions': {k:q[k] for k in FLAGS}}
    def stop(reason):
        return {**out, 'reason': reason}
    if plan_overlay:
        out['hypothesis_source'] = 'TERRAFORM_PLAN_JSON'
    if not plan_overlay and snapshot.get('analysis_restricted') is not False:
        return stop('INPUT_RESTRICTED')
    if not plan_overlay and domain['source'] != 'TERRAFORM_HCL':
        return stop('UNSUPPORTED_HYPOTHESIS_SOURCE')
    if len(rs) > MAX_ITEMS or len({r.id for r in rs}) != len(rs):
        raise ValueError('Resource identity or limit')
    if any(d['resource'] not in (sa, da) for d in domains):
        raise ValueError('Hypothesis must name a session endpoint')
    if any((d.get('hypothesis') or {}).get('status') != 'HYPOTHETICAL_CANDIDATE_ONLY' for d in domains):
        return stop('HYPOTHESIS_NOT_ADMITTED')
    original = {r.id:r for r in rs}
    choices = {d['resource']: term['hypothesis']['ipv4'] for d, term in zip(domains, terms)}
    if len(set(choices.values())) != len(choices):
        return stop('VISIBLE_ADDRESS_CONFLICT')
    for rid in choices:
        selected = original[rid]
        unsupported = ('private_ips','secondary_private_ips','secondary_private_ip_address_count','network_interface',
                       'primary_network_interface','network_interface_id','security_groups','provider','region','count',
                       'for_each','dynamic')
        if (selected.provider != 'aws' or resource_kind(rid) != 'aws_instance'
                or any(k in selected.attributes for k in unsupported)
                or (not plan_overlay and 'private_ip' in selected.attributes)):
            return stop('ENDPOINT_OVERRIDE_NOT_SUPPORTED')
    # A jointly hypothesized address pair must share a known VPC, not merely
    # have individually plausible addresses in unrelated subnets.
    if dual:
        if domains[0]['scope']['vpc'] != domains[1]['scope']['vpc']:
            return stop('PROJECTED_ENDPOINT_IDENTITY_NOT_ESTABLISHED')
    else:
        rid = domain['resource']
        peer_id = da if rid == sa else sa
        peer_resource = original.get(peer_id)
        if peer_resource is None or peer_resource.provider != 'aws' or any(k in peer_resource.attributes for k in ('provider','region','secondary_private_ips','secondary_private_ip_address_count')):
            return stop('PEER_IDENTITY_NOT_ESTABLISHED')
        peer = _selected(original, peer_id)
        if peer is None or peer[0] == choices[rid] or peer[2] != domain['scope']['vpc']:
            return stop('PEER_IDENTITY_NOT_ESTABLISHED')
    # Reject visible duplicates across modeled EC2 instances and ENIs, even
    # across subnet boundaries. A valid pair still does not establish capacity.
    chosen_values = set(choices.values())
    for r in rs:
        if r.id in choices or r.provider != 'aws' or resource_kind(r.id) not in ('aws_instance','aws_network_interface'):
            continue
        a = r.attributes
        values = a.get('private_ips', [])
        if (isinstance(values, list) and any(isinstance(v, str) and v in chosen_values for v in values)) or (isinstance(a.get('private_ip'), str) and a['private_ip'] in chosen_values):
            return stop('VISIBLE_ADDRESS_CONFLICT')
    if plan_overlay:
        validated = project_plan_addresses(plan_raw, identity, choices)
        if validated is None:
            return stop('PLAN_HYPOTHESIS_NOT_CERTIFIED')
        projected, projected_snapshot = validated
    else:
        projected = [replace(r, attributes={**r.attributes, 'private_ip':choices[r.id]}) if r.id in choices else r
                     for r in copy.deepcopy(rs)]
        projected_snapshot = copy.deepcopy(snapshot)
    index = {r.id:r for r in projected}
    src, dst = _selected(index, sa), _selected(index, da)
    if src is None or dst is None or src[0] == dst[0] or src[2] != dst[2]:
        return stop('PROJECTED_ENDPOINT_IDENTITY_NOT_ESTABLISHED')
    for d in domains:
        rid = d['resource']
        candidate = src if rid == sa else dst
        if candidate != (choices[rid], d['scope']['subnet'], d['scope']['vpc']):
            return stop('PROJECTED_MEMBERSHIP_MISMATCH')
    scenario = CommunicationScenario(source_subnet=src[1], source_resource=sa, source_ip=src[0],
                destination_resource=da, destination_ip=dst[0], protocol=q['protocol'],
                source_port=q['source_port'], destination_port=q['destination_port'],
                **{k:q[k] for k in FLAGS if k not in ('complete_routing_config','assume_tracked_response')})
    result = evaluate_projected_session(projected, projected_snapshot, scenario,
                 complete_routing_config=q['complete_routing_config'], assume_tracked_response=q['assume_tracked_response'])
    summary = _summary(result)
    # Keep a hypothetical prediction separate from the ordinary result field.
    return {**out, 'status':'HYPOTHETICAL_STATIC_EVALUATION', 'hypothetical_session': summary,
            'hypothesis_applied_to_copy': True, 'inventory_completeness':'NOT_ESTABLISHED'}
