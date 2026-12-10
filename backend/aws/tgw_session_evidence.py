"""Bounded offline TGW TCP policy checks; no packet or runtime observation."""
import hashlib
import re

from backend.aws.peering_evidence import _load, _timestamp, TARGET_KEYS
from backend.aws.endpoint_evidence import lookup_observed_endpoint
from backend.aws.policy_evidence import _acl, _sg, _port
from backend.aws.prefix_list_evidence import load_link_prefix_lists
from backend.aws.private_nat_evidence import read_private_nat_hypothesis
from backend.iac.plan_adapter import _read
from backend.analyzer.middlebox_evidence import read_middlebox_evidence, translated_policy_ports
from backend.aws.tgw_evidence import CHAIN_FORMAT, reserved_endpoint_address, tgw_prefix_list_times, trace_transit_gateway


def _tgw_references(raw, route, a, b, ai, bi, doc, prefix_raws):
    """Optional normalized claims, bound to exact input bytes; never AWS authentication.

    AZ names alone are insufficient across accounts. A separately collected AZ-ID
    and zone-type assertion is required for each selected workload/attachment subnet.
    """
    if raw is None: return {}, None
    if not isinstance(raw,bytes) or len(raw)>5*1024*1024:
        raise ValueError('Invalid TGW SG reference evidence size/type')
    ev=_read(raw)
    keys={'format','source_input_identity','destination_input_identity','tgw_input_identity','region','collected_at','subnet_zones','records'}
    if not isinstance(ev,dict) or set(ev)!=keys or ev['format']!='cloudpath-tgw-sg-references-v1':
        raise ValueError('Invalid TGW SG reference envelope')
    stamps=[_timestamp(x) for x in (ev['collected_at'],a['collected_at'],b['collected_at'],doc['collected_at'])]
    stamps.extend(_timestamp(_read(x)['collected_at']) for x in prefix_raws if x is not None)
    stamps.extend(map(_timestamp,tgw_prefix_list_times(doc)))
    gap=(max(stamps)-min(stamps)).total_seconds()
    summary=dict(input_identity='sha256-tgw-sg-references-v1:'+hashlib.sha256(raw).hexdigest(),time_gap_seconds=gap,status='UNRESOLVED',reason=None,matched_records=0,live_observation=False)
    def unresolved(reason): return {},dict(summary,reason=reason)
    account=lambda x:isinstance(x,str) and re.fullmatch(r'[0-9]{12}',x) is not None
    ident=lambda x,p:isinstance(x,str) and re.fullmatch(p+r'-[0-9a-f]{8,17}',x) is not None
    zones=ev['subnet_zones'];records=ev['records']
    if not isinstance(zones,list) or len(zones)>600 or not isinstance(records,list) or len(records)>3000:
        raise ValueError('Invalid TGW SG reference list')
    zmap={}
    for z in zones:
        if (not isinstance(z,dict) or set(z)!={'side','subnet_id','zone_name','zone_id','zone_type'} or z['side'] not in ('source','destination') or not ident(z['subnet_id'],'subnet') or
            not all(isinstance(z[k],str) and 0<len(z[k])<=100 for k in ('zone_name','zone_id','zone_type'))):
            raise ValueError('Invalid TGW zone record')
        k=(z['side'],z['subnet_id'])
        if k in zmap: raise ValueError('Duplicate TGW zone record')
        zmap[k]=z
    expected={'side','group_id','group_owner_id','direction','rule_index','pair_index','referenced_group_id','referenced_group_owner_id','referenced_vpc_id','transit_gateway_id'}
    seen=set()
    for rec in records:
        if (not isinstance(rec,dict) or set(rec)!=expected or rec['side'] not in ('source','destination') or rec['direction'] not in ('ingress','egress') or
            not all(type(rec[k]) is int and 0<=rec[k]<=3000 for k in ('rule_index','pair_index')) or not all(account(rec[k]) for k in ('group_owner_id','referenced_group_owner_id')) or
            not all(ident(rec[k],p) for k,p in (('group_id','sg'),('referenced_group_id','sg'),('referenced_vpc_id','vpc'),('transit_gateway_id','tgw')))):
            raise ValueError('Invalid TGW SG reference record')
        k=tuple(rec[k] for k in ('side','group_id','direction','rule_index','pair_index'))
        if k in seen: raise ValueError('Duplicate TGW SG reference record')
        seen.add(k)
    if any(ev[k]!=route[k] for k in ('source_input_identity','destination_input_identity','tgw_input_identity')) or ev['region']!=a['region'] or a['region']!=b['region']:
        return unresolved('TGW_SG_REFERENCE_IDENTITY_MISMATCH')
    if gap>300: return unresolved('TGW_SG_REFERENCE_TIME_GAP')
    req,resp=route['request'],route['response']
    if not req or not resp or req['status']!='TGW_ROUTE_CANDIDATE': return unresolved('TGW_DIRECT_REQUEST_ROUTE_UNCONFIRMED')
    gateway=next((g for g in doc['TransitGateways'] if g['TransitGatewayId']==route['transit_gateway_id']),None)
    attachments={r['TransitGatewayAttachmentId']:r for r in doc['TransitGatewayVpcAttachments']}
    aa,ba=(attachments.get(req[k]) for k in ('source_attachment_id','destination_attachment_id'))
    if not all(isinstance(x,dict) and isinstance(x.get('Options'),dict) and x['Options'].get('SecurityGroupReferencingSupport')=='enable' for x in (gateway,aa,ba)):
        return unresolved('TGW_SG_REFERENCING_NOT_CONFIRMED_ENABLED')
    if not all(account(x.get('VpcOwnerId')) for x in (aa,ba)):
        return unresolved('TGW_VPC_OWNER_UNCONFIRMED')
    # Require a standard, supported AZ for both ends, and positive correlation
    # of local workload and attachment zone IDs. No assumptions from AZ names.
    for side,inv,ep,sub in (('source',ai,route['source_endpoint'],resp['destination_attachment_subnet_id']),('destination',bi,route['destination_endpoint'],req['destination_attachment_subnet_id'])):
        subnets={s['SubnetId']:s for s in inv['Subnets']};ids=[]
        for sid in (ep['subnet_id'],sub):
            z=zmap.get((side,sid))
            if (not z or sid not in subnets or z['zone_name']!=subnets[sid].get('AvailabilityZone') or z['zone_type']!='availability-zone' or
                re.fullmatch(r'[a-z0-9]+-az[0-9]+',z['zone_id']) is None or z['zone_id']=='use1-az3'):
                return unresolved('TGW_SG_ZONE_UNCONFIRMED_OR_UNSUPPORTED')
            ids.append(z['zone_id'])
        if ids[0]!=ids[1]: return unresolved('TGW_SG_ZONE_ID_MISMATCH')
    av={g['GroupId']:g for g in ai['SecurityGroups']};bv={g['GroupId']:g for g in bi['SecurityGroups']}
    if set(av)&set(bv): return unresolved('TGW_SG_GROUP_ID_AMBIGUOUS')
    out={}
    for rec in records:
        if rec['direction']!='ingress': continue  # AWS TGW never supports cross-VPC outbound SG references.
        left,right,local,remote,la,ra=(av,bv,a,b,aa,ba) if rec['side']=='source' else (bv,av,b,a,ba,aa)
        g=left.get(rec['group_id']);ref=right.get(rec['referenced_group_id'])
        if not g or not ref or g.get('VpcId')!=local['vpc_id'] or ref.get('VpcId')!=remote['vpc_id']: continue
        i,j=rec['rule_index'],rec['pair_index'];rules=g['IpPermissions']
        if i>=len(rules) or j>=len(rules[i].get('UserIdGroupPairs',[])): continue
        if rules[i]['UserIdGroupPairs'][j]!={'GroupId':rec['referenced_group_id']}: continue
        if rec['group_owner_id']!=la['VpcOwnerId'] or rec['referenced_group_owner_id']!=ra['VpcOwnerId'] or rec['referenced_vpc_id']!=remote['vpc_id'] or rec['transit_gateway_id']!=route['transit_gateway_id']: continue
        out[tuple(rec[k] for k in ('side','group_id','direction','rule_index','pair_index'))]=rec['referenced_group_id']
    return out,dict(summary,status='NORMALIZED_EVIDENCE_CANDIDATE' if out else 'UNRESOLVED',reason=None if out else 'NO_CORRELATED_TGW_SG_REFERENCE',matched_records=len(out))


def analyze_tgw_session(source_raw, destination_raw, tgw_raw, source_ip, destination_ip,
                        source_port, destination_port, *, source_prefix_list_raw=None, destination_prefix_list_raw=None,
                        sg_reference_raw=None, private_nat_raw=None, middlebox_raw=None):
    if not _port(source_port) or not _port(destination_port):
        raise ValueError('Expected explicit TCP ports in 1..65535')
    nat_mode = private_nat_raw is not None
    private_nat = read_private_nat_hypothesis(private_nat_raw,(source_port,destination_port)) if nat_mode else None
    middlebox = None
    if middlebox_raw is not None:
        inputs = dict(source_file=source_raw, destination_file=destination_raw, tgw_file=tgw_raw,
                      source_prefix_list=source_prefix_list_raw, destination_prefix_list=destination_prefix_list_raw,
                      sg_reference=sg_reference_raw, private_nat=private_nat_raw)
        flow = dict(source_ip=source_ip, destination_ip=destination_ip, source_port=source_port,
                    destination_port=destination_port, protocol='tcp')
        middlebox = read_middlebox_evidence(middlebox_raw, inputs, flow)
    route = trace_transit_gateway(source_raw, destination_raw, tgw_raw, source_ip, destination_ip,
                                  source_prefix_list_raw=source_prefix_list_raw, destination_prefix_list_raw=destination_prefix_list_raw,
                                  private_nat=private_nat, middlebox=middlebox)
    aid, a, ai = _load(source_raw)
    bid, b, bi = _load(destination_raw)
    doc = _read(tgw_raw)
    chain = doc['format'] == CHAIN_FORMAT
    (al, bl), _ = load_link_prefix_lists(source_prefix_list_raw, destination_prefix_list_raw, aid, bid, a, b, doc['collected_at'])
    if chain or nat_mode:
        reference_map = {}
        reference_summary = (dict(status='UNRESOLVED',
                                  reason='PRIVATE_NAT_SG_REFERENCE_UNSUPPORTED' if nat_mode else 'TGW_CHAIN_SG_REFERENCES_UNSUPPORTED',
                                  matched_records=0, live_observation=False) if sg_reference_raw is not None else None)
    else:
        reference_map, reference_summary = _tgw_references(
            sg_reference_raw, route, a, b, ai, bi, doc, (source_prefix_list_raw, destination_prefix_list_raw))
    ae, be = route['source_endpoint'], route['destination_endpoint']
    wire = route.get('private_nat_endpoint')
    assumption = route.get('private_nat_hypothesis')
    request, response = [], []
    result = dict(analysis_type='STATIC_AWS_TGW_PEERING_CHAIN_TCP_CONSTRAINTS' if chain else 'STATIC_AWS_SINGLE_TGW_TCP_CONSTRAINTS',
                  **{k: route[k] for k in ('source_input_identity','destination_input_identity','tgw_input_identity')},
                  scenario=dict(source_ip=source_ip,destination_ip=destination_ip,source_port=source_port,destination_port=destination_port,protocol='tcp'),
                  route=route,request=request,response=response,live_observation=False,
                  limitations=['Uploaded non-atomic snapshots; authenticity, account and AZ identity unverified.',
                               'Same-region single TGW, primary IPv4, single-ENI EC2 and same-AZ attachment model only.',
                               'TGW NACL checks distinguish shared and distinct workload/attachment subnets.',
                               'SG references and prefix lists unresolved; no runtime SG tracking, host or application checks.',
                               'Conditional reply is not a packet observation. No AWS calls or packet transmission.'])

    def endpoint_checks(inv, endpoint, peer, egress, policy_port, *, skip_acl=False):
        groups = {group['GroupId']: group for group in inv['SecurityGroups']}
        prefixes = al if inv is ai else bl
        sg = (dict(status='NOT_APPLICABLE', reason='PRIVATE_NAT_SECURITY_GROUP_NOT_APPLICABLE')
              if endpoint is wire else _sg(groups, endpoint, peer, egress, policy_port, prefix_lists=prefixes))
        nacl = (dict(status='NOT_APPLICABLE', reason='TGW_SAME_SUBNET_DESTINATION_NACL_NOT_EVALUATED')
                if skip_acl else _acl(inv['NetworkAcls'], endpoint, peer, egress, policy_port))
        return [dict(stage=stage, resource=endpoint['eni_id'], policy_destination_port=policy_port,
                     evaluation_mode='INDEPENDENT_CHECK', **evidence)
                for stage, evidence in (
                    ('SOURCE_SG_EGRESS' if egress else 'DESTINATION_SG_INGRESS', sg),
                    ('SOURCE_WORKLOAD_NACL_EGRESS' if egress else 'DESTINATION_WORKLOAD_NACL_INGRESS', nacl))]

    def attachment_acl(inv, subnet, peer, egress, policy_port):
        stage = 'DESTINATION_ATTACHMENT_NACL_EGRESS' if egress else 'SOURCE_ATTACHMENT_NACL_INGRESS'
        evidence = _acl(inv['NetworkAcls'], dict(subnet_id=subnet), peer, egress, policy_port)
        return dict(stage=stage, resource=subnet, policy_destination_port=policy_port,
                    evaluation_mode='INDEPENDENT_CHECK', **evidence)

    source_translation = route.get('middlebox_source_translation')
    if source_translation and 'return_before_reverse' in source_translation:
        claim = middlebox.source_translation
        appliance = lookup_observed_endpoint(source_raw, claim['source_ip'])
        translated_port = claim.get('source_port', source_port)
        before = source_translation['return_before_reverse']
        after = source_translation['return_after_reverse']

        checks_before, checks_after = [], []
        if before['status'] == 'TGW_ROUTE_CANDIDATE':
            receive_subnet = before['destination_attachment_subnet_id']
            same_subnet = receive_subnet == appliance['subnet_id']
            checks_before.extend(endpoint_checks(bi, be, appliance, True, translated_port))
            checks_before.append(attachment_acl(bi, route['request']['destination_attachment_subnet_id'], be, False, translated_port))
            if not same_subnet:
                checks_before.append(attachment_acl(ai, receive_subnet, appliance, True, translated_port))
            checks_before.extend(endpoint_checks(ai, appliance, be, False, translated_port, skip_acl=same_subnet))
        if after['status'] == 'ALLOW_CANDIDATE':
            same_subnet = appliance['subnet_id'] == ae['subnet_id']
            checks_after.extend(endpoint_checks(ai, appliance, ae, True, source_port, skip_acl=same_subnet))
            # The remote source address remains visible after reverse source NAT.
            checks_after.extend(endpoint_checks(ai, ae, be, False, source_port, skip_acl=same_subnet))
        source_translation['return_policy_checks'] = dict(before=checks_before, after=checks_after)

        # The route guard has already established the first SNAT hop and TGW
        # attachment selection. Continue only as an independent policy probe.
        same_subnet = ae['subnet_id'] == appliance['subnet_id']
        request_before = [
            *endpoint_checks(ai, ae, be, True, destination_port, skip_acl=same_subnet),
            *endpoint_checks(ai, appliance, ae, False, destination_port, skip_acl=same_subnet),
        ]
        request_after = [
            *endpoint_checks(ai, appliance, be, True, destination_port),
            attachment_acl(ai, route['response']['destination_attachment_subnet_id'],
                           appliance, False, destination_port),
        ]
        request_route = route['request']['destination_local_route']
        if request_route['status'] == 'ACTIVE_ROUTE_CANDIDATE':
            receive_subnet = route['request']['destination_attachment_subnet_id']
            same_subnet = receive_subnet == be['subnet_id']
            if not same_subnet:
                request_after.append(attachment_acl(bi, receive_subnet, be, True, destination_port))
            request_after.extend(endpoint_checks(
                bi, be, appliance, False, destination_port, skip_acl=same_subnet))
        source_translation['request_policy_checks'] = dict(before=request_before, after=request_after)

    if source_prefix_list_raw is not None or destination_prefix_list_raw is not None:
        result['limitations'][3] = 'SG references remain unresolved; inventory-bound IPv4 prefix lists supported for SG and VPC routes; runtime tracking unverified.'

    if reference_summary is not None:
        result['sg_reference_evidence']=reference_summary
        if not chain:
            result['limitations'][3]='Direct single-TGW inbound SG reference candidates require separately bound metadata, enabled gateway/attachments and supported AZs. Outbound references unresolved; runtime tracking unverified.'
    if chain:
        result['limitations'][1] = 'Same-region TGW peering with explicit per-side associations; primary IPv4, single-ENI EC2 and same-AZ endpoint attachment subnets.'
        result['limitations'][3] = 'SG references across TGW peering are not evaluated. Runtime tracking, host and application state remain unverified.'
    if nat_mode:
        result.update(analysis_type='STATIC_AWS_PRIVATE_NAT_TGW_TCP_CONSTRAINTS',
                      private_nat_hypothesis=assumption or dict(status='UNKNOWN',reason=route['reason']))
        result['limitations'][1:4] = [
            'Same-region primary IPv4 VPCs with distinct client, private NAT and source attachment subnets.',
            'Return to the translated private address and original client are separate conditional legs.',
            'SG references are not evaluated across NAT; translation state and application state remain unverified.',
        ]

    translation_chain = route.get('middlebox_translation_chain')
    if translation_chain and 'request_paths' in translation_chain:
        claims = middlebox.source_translations
        devices = [lookup_observed_endpoint(source_raw, row['source_ip']) for row in claims]
        nat_translation = translation_chain.get('private_nat_translation')
        if nat_translation:
            nat_first = nat_translation['before_source_devices']
            nat_claim = dict(source_ip=wire['private_ip'], source_port=assumption['translated_source_port'],
                             destination_port=destination_port if nat_first else claims[-1]['destination_port'])
            index = 0 if nat_first else len(devices)
            claims = [*claims[:index], nat_claim, *claims[index:]]
            devices.insert(index, wire)
        if middlebox.destination_translation is not None:
            claims = [*claims, middlebox.destination_translation]
            devices.append(lookup_observed_endpoint(destination_raw, claims[-1]['source_ip']))
        endpoints = [ae, *devices, be]
        flows = [dict(source_ip=source_ip, source_port=source_port,
                      destination_ip=destination_ip, destination_port=destination_port)]
        flows.extend(dict(source_ip=row['source_ip'], source_port=row['source_port'],
                          destination_ip=destination_ip, destination_port=row['destination_port'])
                     for row in claims)
        source_attachment = translation_chain['source_attachment_subnet_id']
        destination_attachment = translation_chain['destination_attachment_subnet_id']
        accepted_routes = {'ACTIVE_ROUTE_CANDIDATE', 'ALLOW_CANDIDATE', 'TGW_ROUTE_CANDIDATE'}

        def translated_legs(points, flow_rows, paths, attachments):
            legs = []
            for sender, receiver, packet, path in zip(points[:-1], points[1:], flow_rows, paths, strict=True):
                same_vpc = sender['vpc_id'] == receiver['vpc_id']
                sender_inv = ai if sender['vpc_id'] == ae['vpc_id'] else bi
                receiver_inv = ai if receiver['vpc_id'] == ae['vpc_id'] else bi
                checks = []
                if path['status'] in accepted_routes:
                    port = packet['destination_port']
                    src_peer = {**sender, 'private_ip': packet['source_ip']}
                    dst_peer = {**receiver, 'private_ip': packet['destination_ip']}
                    skip = same_vpc and sender['subnet_id'] == receiver['subnet_id']
                    checks.extend(endpoint_checks(sender_inv, sender, dst_peer, True, port, skip_acl=skip))
                    if not same_vpc:
                        send, receive = attachments
                        checks.append(attachment_acl(sender_inv, send, src_peer, False, port))
                        skip = receive == receiver['subnet_id']
                        if not skip:
                            checks.append(attachment_acl(receiver_inv, receive, dst_peer, True, port))
                    checks.extend(endpoint_checks(receiver_inv, receiver, src_peer, False, port, skip_acl=skip))
                legs.append(dict(source_eni_id=sender['eni_id'], destination_eni_id=receiver['eni_id'],
                                 **packet, route_status=path['status'], route_reason=path['reason'],
                                 route_table_id=path.get('route_table_id'), policy_checks=checks))
            return legs

        reverse_flows = [
            dict(source_ip=packet['destination_ip'], source_port=packet['destination_port'],
                 destination_ip=packet['source_ip'], destination_port=packet['source_port'])
            for packet in reversed(flows)
        ]
        translation_chain['request_legs'] = translated_legs(
            endpoints, flows, translation_chain['request_paths'], (source_attachment, destination_attachment))
        translation_chain['response_legs'] = translated_legs(
            endpoints[::-1], reverse_flows, translation_chain['return_paths'], (destination_attachment, source_attachment))
        if translation_chain.get('private_nat_translation'):
            for key in ('request', 'response'):
                legs = translation_chain[key + '_legs']
                policy = [check['status'] for leg in legs for check in leg['policy_checks']]
                if any(status in ('BLOCKED', 'BLOCK_CANDIDATE') for status in policy):
                    translation_chain[key + '_policy_status'] = 'BLOCK_CANDIDATE'
                elif all(leg['policy_checks'] for leg in legs) and all(
                        status in ('ALLOW_CANDIDATE', 'NOT_APPLICABLE') for status in policy):
                    translation_chain[key + '_policy_status'] = 'ALLOW_CANDIDATE'
                else:
                    translation_chain[key + '_policy_status'] = 'UNKNOWN'

    def add(rows, stage, evidence, active, ep=None, subnet=None):
        rows.append(dict(stage=stage,evaluation_mode=('CONDITIONAL_CHECK' if rows is response else 'PREDICTED_PATH') if active else 'INDEPENDENT_CHECK',
                         vpc_id=ep['vpc_id'] if ep else None, subnet_id=subnet or (ep['subnet_id'] if ep else None),
                         eni_id=ep['eni_id'] if ep and (subnet is None or subnet==ep['subnet_id']) else None, **evidence))
        return active and evidence['status'] in ('ALLOW_CANDIDATE','CONDITIONAL','NOT_APPLICABLE')

    def selected_devices(leg, key):
        extra = (leg.get(key) or {}).get('middlebox_continuation') or {}
        return [hop['endpoint']['eni_id'] for hop in (extra, *extra.get('subsequent_middleboxes', ()))
                if hop.get('next_route') is not None and hop.get('endpoint')]

    translation_ids = [m['eni_id'] for m in middlebox.port_translations] if middlebox else []
    source_key, destination_key = 'source_route', 'destination_local_route'
    def reaches_tgw(leg):
        if not leg['tgw_target_confirmed']:
            return False
        source = leg.get(source_key) or {}
        device = source.get('middlebox_continuation')
        if device is None:
            return leg['source_gateway_confirmed']
        if device.get('chain_stop'):
            return False
        last = (device.get('subsequent_middleboxes') or [device])[-1]
        next_route = last.get('next_route') or {}
        selected = next_route.get('selected_route') or {}
        gateway = next(a['TransitGatewayId'] for a in doc['TransitGatewayVpcAttachments']
                       if a['TransitGatewayAttachmentId'] == leg['source_attachment_id'])
        return (next_route.get('status') == 'ACTIVE_ROUTE_CANDIDATE'
                and [key for key in TARGET_KEYS if key in selected] == ['TransitGatewayId']
                and selected['TransitGatewayId'] == gateway)

    chain_paired = False
    if len(translation_ids) > 1 and route['request'] and route['response']:
        request_stages, reply_stages = (
            [[eni for eni in selected_devices(route[direction], key) if eni in translation_ids]
             for key in (source_key, destination_key)]
            for direction in ('request', 'response'))
        left, right = request_stages
        chain_paired = (left + right == translation_ids and reply_stages == [right[::-1], left[::-1]]
                        and (not (left and right)
                             or (reaches_tgw(route['request']) and reaches_tgw(route['response']))))

    def middlebox_policy(inv, endpoint, src, dst, ingress_port, egress_port):
        # SG rules are evaluated as new flow rules.
        if endpoint is None or not endpoint.get('security_group_ids'):
            return []
        groups = {g['GroupId']: g for g in inv['SecurityGroups']}
        prefixes = al if inv is ai else bl
        return [
            dict(stage='MIDDLEBOX_SG_INGRESS', **_sg(groups, endpoint, src, False, ingress_port, prefix_lists=prefixes)),
            dict(stage='MIDDLEBOX_NACL_INGRESS', **_acl(inv['NetworkAcls'], endpoint, src, False, ingress_port)),
            dict(stage='MIDDLEBOX_SG_EGRESS', **_sg(groups, endpoint, dst, True, egress_port, prefix_lists=prefixes)),
            dict(stage='MIDDLEBOX_NACL_EGRESS', **_acl(inv['NetworkAcls'], endpoint, dst, True, egress_port)),
        ]

    tracking = middlebox.return_tracking if middlebox else {}
    request_sg_admitted = set()

    def direction(rows,src,dst,si,di,r,rev,port,enabled):
        # Destination attachment subnet is recorded before each direction's route checks.
        sa,da=rev['destination_attachment_subnet_id'],r['destination_attachment_subnet_id']
        reply = rows is response
        initial = None
        if reply and translation_ids:
            eni_id = translation_ids[-1]
            for key, opposite in (('source_route', 'destination_local_route'),
                                  ('destination_local_route', 'source_route')):
                in_reply = eni_id in selected_devices(r, key)
                in_request = eni_id in selected_devices(rev, opposite)
                if in_reply or in_request:
                    initial = translated_policy_ports(
                        middlebox, eni_id, True, source_port, destination_port,
                        paired=(in_reply and in_request if len(translation_ids) == 1 else chain_paired),
                        nat_mode=nat_mode)
                    if initial['status'] != 'UNKNOWN':
                        initial = {**initial, 'egress_port': initial['ingress_port']}
                    break
            if initial is None and len(translation_ids) > 1 and any(
                    eni in translation_ids for leg in (r, rev)
                    for key in (source_key, destination_key) for eni in selected_devices(leg, key)):
                initial = dict(status='UNKNOWN', reason='MIDDLEBOX_TRANSLATION_PATH_UNCONFIRMED')

        def evaluate_port(mapping, evaluate):
            if mapping is None:
                return evaluate(port)
            if mapping['status'] == 'UNKNOWN':
                return dict(status='UNKNOWN', reason=mapping['reason'])
            selected = mapping['egress_port']
            return dict(evaluate(selected), policy_destination_port=selected)

        def acl(inv, sub, peer, egress, mapping=None):
            return evaluate_port(mapping, lambda selected: _acl(
                inv['NetworkAcls'], dict(subnet_id=sub), peer, egress, selected))

        def outgoing(step, fallback):
            root = step.get('middlebox_continuation')
            if root is None:
                return fallback
            hops = [root, *root.get('subsequent_middleboxes', ())]
            return next((hop['port_translation'] for hop in reversed(hops)
                         if 'port_translation' in hop), fallback)
        tracked=dict(status='CONDITIONAL',reason='REQUIRES_ESTABLISHED_TRACKED_REQUEST')
        skip=dict(status='NOT_APPLICABLE',reason='TGW_SAME_SUBNET_DESTINATION_NACL_NOT_EVALUATED')
        # Keep each route layer separate; a missing layer cannot be rendered as a pass.
        def route_step(key, incoming=None):
            layer=r.get(key)
            if not layer:
                return dict(status='UNKNOWN',reason=r.get('tgw_route_reason',r['reason']),route_evidence=None)
            status=layer['status']; reason=layer['reason']
            if status=='ACTIVE_ROUTE_CANDIDATE': status='ALLOW_CANDIDATE'
            elif status!='BLOCKED': status='UNKNOWN'
            result = dict(status=status,reason=reason,route_evidence=layer,route_table_id=layer.get('route_table_id') or (r.get('tgw_route_table_id') if key=='tgw_route' else None))
            if 'middlebox_continuation' in layer:
                extra = layer['middlebox_continuation']
                owner = si if key == 'source_route' else di
                interfaces = {eni['NetworkInterfaceId']: eni for eni in owner['NetworkInterfaces']}

                paired_devices = selected_devices(
                    rev, 'destination_local_route' if key == 'source_route' else 'source_route')

                def with_policy(hop, upstream):
                    endpoint = hop.get('endpoint')
                    if not endpoint or hop.get('next_route') is None:
                        return hop
                    eni = interfaces.get(endpoint['eni_id'])
                    if eni is None:
                        return hop
                    translation = translated_policy_ports(
                        middlebox, endpoint['eni_id'], rows is response, source_port,
                        destination_port, paired=(endpoint['eni_id'] in paired_devices
                                                  if len(translation_ids) == 1 else chain_paired),
                        nat_mode=nat_mode)
                    if translation and upstream and upstream['status'] == 'UNKNOWN':
                        translation = dict(status='UNKNOWN', reason=upstream['reason'])
                    if translation is None and upstream is not None:
                        if upstream['status'] == 'UNKNOWN':
                            translation = dict(status='UNKNOWN', reason=upstream['reason'])
                        else:
                            translated_port = upstream['egress_port']
                            translation = dict(status='CONDITIONAL_CANDIDATE',
                                               reason='MIDDLEBOX_UPSTREAM_PORT_TRANSLATION_ASSUMED',
                                               ingress_port=translated_port, egress_port=translated_port)
                    if translation:
                        hop = {**hop, 'port_translation': translation}
                        if translation['status'] == 'UNKNOWN':
                            return hop
                    ports = (port, port) if not translation else (
                        translation['ingress_port'], translation['egress_port'])
                    checks = middlebox_policy(owner, {
                        **endpoint, 'security_group_ids': [g['GroupId'] for g in eni.get('Groups', ())]
                    }, src, dst, *ports)
                    if endpoint['eni_id'] in tracking and checks:
                        key_for_tracking = (owner['Vpcs'][0]['VpcId'], endpoint['eni_id'])
                        if reply:
                            if not tracking[endpoint['eni_id']]:
                                tracked_status = 'NOT_APPLICABLE'
                                tracked_reason = 'MIDDLEBOX_RETURN_TRACKING_NOT_ASSERTED'
                            elif key_for_tracking in request_sg_admitted:
                                tracked_status = 'CONDITIONAL_CANDIDATE'
                                tracked_reason = 'MIDDLEBOX_RETURN_TRACKING_ASSUMED'
                            else:
                                tracked_status = 'UNKNOWN'
                                tracked_reason = 'MIDDLEBOX_RETURN_REQUEST_SG_UNCONFIRMED'
                            hop = {**hop, 'tracked_return': dict(status=tracked_status, reason=tracked_reason)}
                        elif all(check['status'] == 'ALLOW_CANDIDATE' for check in checks
                                 if check['stage'] in ('MIDDLEBOX_SG_INGRESS', 'MIDDLEBOX_SG_EGRESS')):
                            request_sg_admitted.add(key_for_tracking)
                    return {**hop, 'policy_checks': checks} if checks else hop

                extra = with_policy(extra, incoming)
                upstream = extra.get('port_translation')
                if 'subsequent_middleboxes' in extra:
                    subsequent = []
                    for hop in extra['subsequent_middleboxes']:
                        checked = with_policy(hop, upstream)
                        upstream = checked.get('port_translation', upstream)
                        subsequent.append(checked)
                    extra = {**extra, 'subsequent_middleboxes': subsequent}
                result['middlebox_continuation'] = extra
            return result
        sr=route_step('source_route', initial)
        incoming = outgoing(sr, initial)
        if incoming and incoming['status'] != 'UNKNOWN' and not reaches_tgw(r):
            incoming = dict(status='UNKNOWN', reason='MIDDLEBOX_TRANSLATION_PATH_UNCONFIRMED')
        dr=route_step('destination_local_route', incoming)
        final = outgoing(dr, incoming)
        destination_device = dr.get('middlebox_continuation')
        if final and destination_device and final['status'] != 'UNKNOWN':
            terminal = (destination_device.get('subsequent_middleboxes') or [destination_device])[-1]
            next_route = terminal.get('next_route') or {}
            selected = next_route.get('selected_route') or {}
            if (destination_device.get('chain_stop') or next_route.get('status') != 'ACTIVE_ROUTE_CANDIDATE'
                    or [key for key in TARGET_KEYS if key in selected] != ['GatewayId']
                    or selected['GatewayId'] != 'local'):
                final = dict(status='UNKNOWN', reason='MIDDLEBOX_TRANSLATION_PATH_UNCONFIRMED')
        if final and destination_device is None and dr['status'] != 'ALLOW_CANDIDATE':
            final = dict(status='UNKNOWN', reason='MIDDLEBOX_TRANSLATION_PATH_UNCONFIRMED')
        if da==dst['subnet_id'] and dr['status']!='ALLOW_CANDIDATE':
            skip=dict(status='UNKNOWN',reason='TGW_SAME_SUBNET_NACL_APPLICABILITY_UNCONFIRMED')
        def sg(inv,ep,peer,egress,mapping=None):
            def match(gid,i,j,pair):
                if reply or egress or r['status']!='TGW_ROUTE_CANDIDATE' or any(x['status']!='ALLOW_CANDIDATE' for x in (sr,dr)): return None
                key=('source' if inv is ai else 'destination',gid,'ingress',i,j)
                ref=reference_map.get(key)
                if ref is None or pair!={'GroupId':ref} or ref not in peer['security_group_ids'] or not ep.get('eni_id') or not peer.get('eni_id') or ep['eni_id']==peer['eni_id']: return None
                return dict(referenced_group_id=ref,peer_eni_id=peer['eni_id'],peer_private_ip=peer['private_ip'],reference_scope='DIRECT_SINGLE_TGW_PRIVATE_ENI',transit_gateway_id=route['transit_gateway_id'],reference_evidence_identity=reference_summary['input_identity'],reference_pair_index=j)
            return evaluate_port(mapping, lambda selected: _sg(
                {g['GroupId']:g for g in inv['SecurityGroups']},ep,peer,egress,selected,
                prefix_lists=al if inv is ai else bl,peer_reference=match if reference_map else None))
        tgw_steps = []
        for seq, hop in enumerate(r.get('gateway_hops', ()), 1):
            details = {**hop, 'status': 'ALLOW_CANDIDATE' if hop['status'] == 'ACTIVE_ROUTE_CANDIDATE' else hop['status']}
            tgw_steps.append((f'TGW_ROUTE_HOP_{seq}', details, None, None))
        if not tgw_steps:
            tgw_steps.append(('TGW_ROUTE', route_step('tgw_route'),src,sa))
        steps=[('SOURCE_SG_EGRESS',tracked if reply else sg(si,src,dst,True),src,None),
               ('SOURCE_WORKLOAD_NACL_EGRESS',acl(si,src['subnet_id'],dst,True,initial),src,None),
               ('SOURCE_VPC_ROUTE',sr,src,None),
               # AWS applies attachment ingress (original source IP) on traffic toward TGW.
               ('SOURCE_ATTACHMENT_NACL_INGRESS',acl(si,sa,src,False,incoming),src,sa),
               *tgw_steps,
               ('DESTINATION_ATTACHMENT_LOCAL_ROUTE',dr,dst,da),
               # AWS: no NACL evaluation from TGW to instance in same subnet.
               ('DESTINATION_ATTACHMENT_NACL_EGRESS',skip if da==dst['subnet_id'] else acl(di,da,dst,True,final),dst,da),
               ('DESTINATION_WORKLOAD_NACL_INGRESS',skip if da==dst['subnet_id'] else acl(di,dst['subnet_id'],src,False,final),dst,None),
               ('DESTINATION_SG_INGRESS',tracked if reply else sg(di,dst,src,False,final),dst,None)]
        if nat_mode:
            nat_status = dict(status='CONDITIONAL',reason='PRIVATE_NAT_REPLY_STATE_ASSUMED' if reply else 'PRIVATE_NAT_SNAT_PORT_ASSUMED')
            if reply:
                steps = steps[:-1] + [
                    ('PRIVATE_NAT_REVERSE_MAPPING',nat_status,wire,None),
                    ('PRIVATE_NAT_CLIENT_RETURN_ROUTE',route['private_nat_return_route'],wire,None),
                    ('PRIVATE_NAT_CLIENT_EGRESS',_acl(ai['NetworkAcls'],wire,ae,True,source_port),wire,None),
                    ('PRIVATE_NAT_CLIENT_INGRESS',_acl(ai['NetworkAcls'],ae,be,False,source_port),ae,None),
                    ('PRIVATE_NAT_CLIENT_SG_INGRESS',tracked,ae,None),
                ]
            else:
                steps = [
                    ('PRIVATE_NAT_CLIENT_SG_EGRESS',sg(ai,ae,dst,True),ae,None),
                    ('PRIVATE_NAT_CLIENT_NACL_EGRESS',_acl(ai['NetworkAcls'],ae,dst,True,port),ae,None),
                    ('PRIVATE_NAT_CLIENT_ROUTE',route['private_nat_source_route'],ae,None),
                    ('PRIVATE_NAT_SUBNET_INGRESS',_acl(ai['NetworkAcls'],wire,ae,False,port),wire,None),
                    ('PRIVATE_NAT_SNAT',nat_status,wire,None),
                ] + steps[1:]
        active=enabled; stop=None; status='CONDITIONAL_CANDIDATE' if enabled else 'NOT_EVALUATED'
        for stage,ev,ep,sub in steps:
            was=active; active=add(rows,stage,ev,active,ep,sub)
            if was and not active:
                stop=stage; status='BLOCKED' if ev['status']=='BLOCKED' else 'UNKNOWN'
        return status,stop

    if not route['request'] or not route['response'] or not ae or not be:
        add(request,'TGW_SCOPE',dict(status='UNKNOWN',reason=route['reason']),True)
        req,stop='UNKNOWN','TGW_SCOPE'; resp,rstop='NOT_EVALUATED',None
    elif reserved_endpoint_address(ai, ae) or reserved_endpoint_address(bi, be):
        add(request,'TGW_SCOPE',dict(status='UNKNOWN',reason='AWS_RESERVED_SUBNET_ADDRESS'),True)
        req,stop='UNKNOWN','TGW_SCOPE'; resp,rstop='NOT_EVALUATED',None
    else:
        tg_source = wire if nat_mode else ae
        reply_port = assumption['translated_source_port'] if nat_mode else source_port
        req,stop=direction(request,tg_source,be,ai,bi,route['request'],route['response'],destination_port,True)
        resp,rstop=direction(response,be,tg_source,bi,ai,route['response'],route['request'],reply_port,req=='CONDITIONAL_CANDIDATE')
        if nat_mode and not (middlebox and middlebox.source_translations):
            result['translated_tuples'] = {
                'request_after_snat': {'source_ip':wire['private_ip'],'source_port':reply_port,
                                       'destination_ip':destination_ip,'destination_port':destination_port},
                'return_before_reverse_nat': {'source_ip':destination_ip,'source_port':destination_port,
                                              'destination_ip':wire['private_ip'],'destination_port':reply_port},
                'return_after_reverse_nat': {'source_ip':destination_ip,'source_port':destination_port,
                                             'destination_ip':source_ip,'destination_port':source_port},
            }
    nat_assumptions = assumption.get('assumptions',[]) if assumption else []
    return dict(result,request_status=req,response_status=resp,first_request_stop=stop,
                conditional_first_response_stop=rstop,session_status='BLOCKED' if req=='BLOCKED' else 'UNKNOWN',
                response_assumptions=['REQUEST_DELIVERY_PREDICTED','TCP_REPLY_CONNECTION_TRACKED',*nat_assumptions])
