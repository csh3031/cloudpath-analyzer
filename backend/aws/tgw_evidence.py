"""Offline IPv4 routing through TGW attachment and table evidence."""
import hashlib
import json
import re
from collections import defaultdict
from ipaddress import IPv4Address, IPv4Network

from backend.aws.peering_evidence import _load, _timestamp, _primary_only, TARGET_KEYS
from backend.aws.endpoint_evidence import lookup_observed_endpoint
from backend.aws.route_evidence import select_link_vpc_route
from backend.aws.prefix_list_evidence import FORMAT as PREFIX_LIST_FORMAT, load_link_prefix_lists, load_prefix_lists
from backend.aws.private_nat_evidence import bound_private_nat, private_nat_route
from backend.iac.plan_adapter import _read

SINGLE_FORMAT = 'cloudpath-tgw-evidence-v1'
CHAIN_FORMAT = 'cloudpath-tgw-peering-chain-evidence-v1'
MAX_GATEWAYS = 8


def _id(value, prefix):
    if not isinstance(value, str) or not re.fullmatch(prefix + r'-[0-9a-f]{8,17}', value):
        raise ValueError('Invalid TGW evidence identifier: '+prefix)
    return value


def _rows(value, key, prefix):
    if not isinstance(value, list) or len(value)>300:
        raise ValueError('Invalid bounded TGW evidence list')
    out={}
    for row in value:
        if not isinstance(row,dict):
            raise ValueError('Invalid TGW evidence row')
        ident=_id(row.get(key),prefix)
        if ident in out:
            raise ValueError('Duplicate TGW evidence identifier')
        out[ident]=row
    return out


def tgw_prefix_list_times(doc):
    """Timestamp claims are considered with the other supplied evidence."""
    return tuple(export['prefix_list_export']['entries']['collected_at']
                 for export in doc['route_exports']
                 if isinstance(export,dict) and isinstance(export.get('prefix_list_export'),dict)
                 and isinstance(export['prefix_list_export'].get('entries'),dict)
                 and 'collected_at' in export['prefix_list_export']['entries'])


def _table_prefix_sources(exports, region, link_time, times, vpc_sources):
    versions = defaultdict(set)
    def track(lists):
        for pid,row in (lists or {}).items():
            if row['reason'] is None:
                versions[pid].add((row.get('kind'),row['version'],frozenset(row['networks'])))
    for lists in vpc_sources:
        track(lists)
    by_table = {}
    for table,export in exports.items():
        claims = export.get('prefix_list_export')
        entries = claims.get('entries') if isinstance(claims,dict) and claims.get('complete') is True else None
        if isinstance(entries,dict) and entries.get('format') == PREFIX_LIST_FORMAT:
            lists, summary = load_prefix_lists(json.dumps(entries).encode(),table,region,link_time,
                                               additional_times=times)
            by_table[table] = lists, summary['reason']
            track(lists)
    return by_table, {pid for pid,variants in versions.items() if len(variants)>1}


def _table_prefix_matches(export, dest, gateway, context):
    """Project complete customer-managed references to candidate IPv4 routes."""
    if 'prefix_list_export' not in export:
        return [], None
    claims = export['prefix_list_export']
    fields = {'complete','references','entries'}
    if not isinstance(claims,dict) or set(claims)!=fields:
        raise ValueError('Invalid TGW table prefix list export')
    if claims['complete'] is not True:
        return [], 'TGW_PREFIX_LIST_EXPORT_INCOMPLETE'
    refs = _rows(claims['references'],'PrefixListId','pl')
    entries = claims['entries']
    if entries is None:
        # An explicitly complete export may declare that the table has no
        # prefix list references. Missing entries for a real reference are unknown.
        return ([], 'TGW_PREFIX_LIST_EVIDENCE_MISSING') if refs else ([], None)
    if not isinstance(entries,dict) or entries.get('format')!=PREFIX_LIST_FORMAT:
        return [], 'TGW_PREFIX_LIST_PROFILE_UNSUPPORTED'
    table = export['TransitGatewayRouteTableId']
    sources, conflicts, attachments = context
    lists, reason = sources[table]
    if reason:
        return [], reason
    if refs.keys()!=lists.keys():
        return [], 'TGW_PREFIX_LIST_EVIDENCE_MISSING'
    if refs.keys() & conflicts:
        return [], 'TGW_PREFIX_LIST_EVIDENCE_CONFLICT'
    pending = []
    for pid, ref in refs.items():
        fields = {'PrefixListId','TransitGatewayRouteTableId','State','Blackhole','TransitGatewayAttachment'}
        blackhole = ref.get('Blackhole')
        target = ref.get('TransitGatewayAttachment')
        if (set(ref)!=fields or ref['TransitGatewayRouteTableId']!=table or ref['State']!='available'
                or type(blackhole) is not bool):
            return [], 'TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'
        row = lists[pid]
        if row['reason']:
            return [], row['reason']
        if blackhole:
            if target is not None:
                return [], 'TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'
            attachment_rows = []
        else:
            if not isinstance(target,dict) or set(target)!={'TransitGatewayAttachmentId','ResourceType','ResourceId'}:
                return [], 'TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'
            attachment_id = target['TransitGatewayAttachmentId']
            att = attachments.get(attachment_id) if isinstance(attachment_id,str) else None
            if (not att or target['ResourceType']!='vpc' or target['ResourceId']!=att.get('VpcId')
                    or not isinstance(target['ResourceId'],str)
                    or att.get('State')!='available' or att.get('TransitGatewayId')!=gateway):
                return [], 'TGW_PREFIX_LIST_REFERENCE_UNCONFIRMED'
            attachment_rows = [target]
        matches = [n for n in row['networks'] if dest in n]
        if not matches:
            continue
        net = max(matches,key=lambda n:n.prefixlen)
        pending.append((net.prefixlen,dict(DestinationCidrBlock=str(net), Type='prefix-list',
                State='blackhole' if blackhole else 'active',TransitGatewayAttachments=attachment_rows,
                PrefixListId=pid,prefix_list_version=row['version'])))
    return pending, None


def _select_tgw(routes, dst, *, static_priority=False, prefix_matches=()):
    if not isinstance(routes,list) or len(routes)>300:
        raise ValueError('Invalid TGW routes list')
    matches=list(prefix_matches)
    for r in routes:
        if not isinstance(r,dict):
            raise ValueError('Invalid TGW route')
        if r.get('PrefixListId') or r.get('DestinationPrefixListId') or not r.get('DestinationCidrBlock'):
            return dict(status='UNKNOWN',reason='TGW_DESTINATION_UNRESOLVED')
        try:
            net=IPv4Network(r['DestinationCidrBlock'])
        except (ValueError,TypeError):
            return dict(status='UNKNOWN',reason='TGW_NON_IPV4_OR_INVALID_ROUTE')
        if dst in net:
            matches.append((net.prefixlen,r))
    if not matches:
        return dict(status='UNKNOWN',reason='TGW_MATCHING_ROUTE_NOT_OBSERVED')
    longest=max(n for n,_ in matches)
    chosen=[r for n,r in matches if n==longest]
    if static_priority and len(chosen) > 1 and all(r.get('Type') in ('static', 'propagated') for r in chosen):
        # TGW prefers static routes of the same prefix; propagated attachment
        # subtypes may require additional metadata, so leave those ties unknown.
        chosen = [r for r in chosen if r['Type'] == 'static'] or chosen
    if len(chosen)!=1:
        return dict(status='UNKNOWN',reason='TGW_EQUAL_PREFIX_PRIORITY_UNSUPPORTED')
    r=chosen[0]
    # Keep only bounded, relevant evidence, not arbitrary uploaded fields.
    target=r.get('TransitGatewayAttachments',[])
    if not isinstance(target,list) or len(target)>300 or any(not isinstance(x,dict) for x in target):
        raise ValueError('Invalid TGW route attachments')
    ids=[_id(x.get('TransitGatewayAttachmentId'),'tgw-attach') for x in target]
    result=dict(selected_route=dict(DestinationCidrBlock=r['DestinationCidrBlock'],State=r.get('State'),Type=r.get('Type'),attachment_ids=ids))
    prefix = r.get('Type')=='prefix-list' and any(selected is r for _,selected in prefix_matches)
    if prefix:
        result['selected_route'].update(PrefixListId=r['PrefixListId'],prefix_list_version=r['prefix_list_version'])
    if r.get('State')=='blackhole':
        return dict(result,status='BLOCKED',reason='TGW_SELECTED_BLACKHOLE')
    if r.get('State')!='active' or (r.get('Type') not in ('static','propagated') and not prefix) or len(ids)!=1:
        return dict(result,status='UNKNOWN',reason='TGW_ROUTE_TARGET_UNCONFIRMED')
    return dict(result,status='ACTIVE_ROUTE_CANDIDATE',reason='TGW_ACTIVE_ROUTE')


def _gateway_lookup(gateway, attachment, tables, exports, dest, prefix_context, *, static_priority=False):
    association = attachment.get('Association')
    if not isinstance(association, dict) or association.get('State') != 'associated':
        return None, None, 'TGW_ASSOCIATION_NOT_CONFIRMED'
    table_id = association.get('TransitGatewayRouteTableId')
    table = tables.get(table_id) if isinstance(table_id, str) else None
    if not table or table.get('TransitGatewayId') != gateway or table.get('State') != 'available':
        return None, None, 'TGW_TABLE_NOT_CONFIRMED'
    export = exports.get(table_id)
    if not export or export.get('AdditionalRoutesAvailable') is not False or export.get('complete') is not True:
        return table_id, None, 'TGW_ROUTE_EXPORT_INCOMPLETE'
    matches, reason = _table_prefix_matches(export,dest,gateway,prefix_context)
    route = (dict(status='UNKNOWN',reason=reason) if reason else
             _select_tgw(export.get('Routes'),dest,static_priority=static_priority,prefix_matches=matches))
    return table_id, route, route['reason']


def _peering_rows(doc, vpc_attachments):
    rows = _rows(doc['TransitGatewayPeeringAttachments'], 'TransitGatewayAttachmentId', 'tgw-attach')
    if rows.keys() & vpc_attachments.keys():
        raise ValueError('TGW VPC and peering attachment identities collide')
    for row in rows.values():
        sides = row.get('Endpoints')
        if (not isinstance(sides, list) or len(sides) != 2
                or any(not isinstance(side, dict) or set(side) != {'TransitGatewayId', 'Region', 'Association'}
                       for side in sides)):
            raise ValueError('Expected both TGW peering endpoints with their own associations')
        if len({_id(side['TransitGatewayId'], 'tgw') for side in sides}) != 2:
            raise ValueError('TGW peering endpoints must be distinct')
    return rows


def _gateway_chain(src, dst, dest, peers, gateways, tables, exports, region, prefix_context):
    """Follow exported routes at each explicitly attested ingress attachment."""
    gateway = src['TransitGatewayId']
    attachment = src
    visited, hops = set(), []
    for _ in range(MAX_GATEWAYS):
        visited.add(gateway)
        table_id, route, reason = _gateway_lookup(gateway,attachment,tables,exports,dest,prefix_context,static_priority=True)
        hop = dict(transit_gateway_id=gateway, route_table_id=table_id, route_evidence=route,
                   status=route['status'] if route else 'UNKNOWN', reason=reason)
        hops.append(hop)
        if hop['status'] != 'ACTIVE_ROUTE_CANDIDATE':
            break
        selected = route['selected_route']
        target = selected['attachment_ids'][0]
        hop['outbound_attachment_id'] = target
        if target == dst['TransitGatewayAttachmentId'] and gateway == dst['TransitGatewayId']:
            break
        peer = peers.get(target)
        endpoints = {side['TransitGatewayId']: side for side in peer['Endpoints']} if peer else {}
        if (not peer or peer.get('State') != 'available' or gateway not in endpoints
                or selected['Type'] != 'static' or any(side['Region'] != region for side in endpoints.values())):
            hop.update(status='UNKNOWN', reason='TGW_PEERING_TARGET_UNCONFIRMED')
            break
        remote = next(identity for identity in endpoints if identity != gateway)
        state = gateways.get(remote, {}).get('State')
        if remote in visited:
            hop.update(status='UNKNOWN', reason='TGW_GATEWAY_CYCLE')
            break
        if state != 'available':
            hop.update(status='UNKNOWN', reason='TGW_PEERING_TARGET_UNCONFIRMED')
            break
        if len(hops) == MAX_GATEWAYS:
            hop.update(status='UNKNOWN', reason='TGW_GATEWAY_HOP_LIMIT')
            break
        hop['next_transit_gateway_id'] = remote
        gateway, attachment = remote, endpoints[remote]
    return hops


def trace_transit_gateway(source_raw,destination_raw,tgw_raw,source_ip,destination_ip, *, source_prefix_list_raw=None,
                          destination_prefix_list_raw=None, private_nat=None):
    aid,a,ai=_load(source_raw); bid,b,bi=_load(destination_raw)
    doc=_read(tgw_raw)
    base_fields = {'format','collected_at','region','TransitGateways','TransitGatewayVpcAttachments','TransitGatewayRouteTables','route_exports'}
    chain = doc.get('format') == CHAIN_FORMAT
    if set(doc) != (base_fields | {'TransitGatewayPeeringAttachments'} if chain else base_fields) or doc.get('format') not in (SINGLE_FORMAT, CHAIN_FORMAT):
        raise ValueError('Expected a supported TGW evidence wrapper')
    gateways=_rows(doc['TransitGateways'],'TransitGatewayId','tgw')
    attachments=_rows(doc['TransitGatewayVpcAttachments'],'TransitGatewayAttachmentId','tgw-attach')
    tables=_rows(doc['TransitGatewayRouteTables'],'TransitGatewayRouteTableId','tgw-rtb')
    exports=_rows(doc['route_exports'],'TransitGatewayRouteTableId','tgw-rtb')
    peers = _peering_rows(doc, attachments) if chain else {}
    times=[_timestamp(x) for x in (a['collected_at'],b['collected_at'],doc['collected_at'])]
    gap=(max(times)-min(times)).total_seconds()
    result=dict(analysis_type='STATIC_AWS_TGW_PEERING_CHAIN_ROUTE' if chain else 'STATIC_AWS_SINGLE_TGW_ROUTE',
                source_input_identity=aid,destination_input_identity=bid,
                tgw_input_identity=('sha256-tgw-chain-v1:' if chain else 'sha256-tgw-v1:')+hashlib.sha256(tgw_raw).hexdigest(),
                source_vpc_id=a['vpc_id'],destination_vpc_id=b['vpc_id'],
                source_ip=source_ip,destination_ip=destination_ip,time_gap_seconds=gap,transit_gateway_id=None,
                source_endpoint=None,destination_endpoint=None,request=None,response=None,request_status='NOT_EVALUATED',response_status='NOT_EVALUATED',
                policy_status='NOT_EVALUATED',session_status='UNKNOWN',live_observation=False,
                limitations=['Uploaded normalized evidence is unauthenticated and non-atomic; completeness asserted, not verified.',
                             'Same-region single TGW, two nonoverlapping primary IPv4 VPC CIDRs, single-ENI EC2; same-AZ attachment subnet required on both sides for this bounded model.',
                             'No prefix-list expansion, equal-prefix priority, appliance mode, VPN, Direct Connect or TGW peering inference.',
                             'No SG/NACL, host, runtime, account identity or AWS API verification.'])
    (al, bl), (als, bls) = load_link_prefix_lists(source_prefix_list_raw, destination_prefix_list_raw, aid, bid, a, b, doc['collected_at'])
    table_prefixes = any('prefix_list_export' in export for export in exports.values())
    prefix_context = ({},set(),attachments)
    if table_prefixes:
        prefix_times = (a['collected_at'],b['collected_at'],*tgw_prefix_list_times(doc)) + tuple(
            _read(raw)['collected_at'] for raw in (source_prefix_list_raw,destination_prefix_list_raw) if raw is not None)
        sources, conflicts = _table_prefix_sources(exports,doc['region'],doc['collected_at'],prefix_times,(al,bl))
        prefix_context = (sources,conflicts,attachments)
    if als is not None or bls is not None:
        result['prefix_list_evidence'] = dict(source=als, destination=bls)
        result['limitations'][2] = 'VPC-side prefix lists only; no TGW-table prefix-list expansion, equal-prefix priority, appliance mode, VPN, Direct Connect or TGW peering inference.'
    if chain:
        result['limitations'][1:3] = [
            'Same-region explicit TGW peering, primary IPv4, single-ENI EC2; same-AZ attachment subnets at both VPCs.',
            'Up to eight TGWs per direction. Static peering routes only; no TGW-table prefix list, appliance mode, VPN, Direct Connect or NAT inference.',
        ]
    def finish(status,reason): return dict(result,status=status,reason=reason)
    if private_nat is not None:
        result['analysis_type'] = 'STATIC_AWS_PRIVATE_NAT_TGW_ROUTE'
        result['limitations'][1:3] = [
            'Same-region primary IPv4 VPCs, with distinct source, private NAT and source attachment subnets.',
            'Only a bound single-primary private NAT address and explicit return-port hypothesis are supported.',
        ]
    if table_prefixes:
        prefix_limit='TGW table candidates use explicitly complete, table-bound IPv4 customer-managed prefix references. Equal-prefix conflicts with a prefix reference remain unresolved.'
        if private_nat is None:
            result['limitations'][2] = (
                'Up to eight TGWs per direction. Static peering routes only. Appliance mode, VPN and Direct Connect are outside this profile.'
                if chain else 'Appliance mode, VPN and Direct Connect are outside this single-TGW profile.')
        result['limitations'].append(prefix_limit)
    if a['vpc_id']==b['vpc_id'] or a['region']!=b['region'] or doc['region']!=a['region']:
        return finish('UNKNOWN','VPC_OR_REGION_SCOPE_UNSUPPORTED')
    if gap>300: return finish('UNKNOWN','SNAPSHOT_TIME_GAP')
    av,bv=ai['Vpcs'][0],bi['Vpcs'][0]
    if not _primary_only(av) or not _primary_only(bv) or IPv4Network(av['CidrBlock']).overlaps(IPv4Network(bv['CidrBlock'])):
        return finish('UNKNOWN','VPC_CIDR_SCOPE_UNSUPPORTED')
    ae,be=lookup_observed_endpoint(source_raw,source_ip),lookup_observed_endpoint(destination_raw,destination_ip)
    result.update(source_endpoint=ae,destination_endpoint=be)
    if any(e['status']!='ENDPOINT_CANDIDATE' for e in (ae,be)):
        return finish('UNKNOWN','ENDPOINT_NOT_CONFIRMED')
    source_wire = ae
    if private_nat is not None:
        source_wire, summary = bound_private_nat(private_nat,result,ai,ae)
        result['private_nat_hypothesis'] = summary
        if source_wire is None:
            return finish('UNKNOWN',summary['reason'])
        result.update(private_nat_endpoint=source_wire,
                      private_nat_source_route=private_nat_route(
                          ai,ae['subnet_id'],destination_ip,al,'NatGatewayId',summary['nat_gateway_id']),
                      private_nat_return_route=private_nat_route(ai,source_wire['subnet_id'],source_ip,al,'GatewayId','local'))
    def find_attach(vpc):
        rows=[r for r in attachments.values() if r.get('VpcId')==vpc]
        return rows[0] if len(rows)==1 else None
    aa,ba=find_attach(a['vpc_id']),find_attach(b['vpc_id'])
    if aa is None or ba is None: return finish('UNKNOWN','VPC_ATTACHMENT_MISSING_OR_AMBIGUOUS')
    gateway, destination_gateway = (attachment.get('TransitGatewayId') for attachment in (aa, ba))
    if (not chain and gateway != destination_gateway
            or any(not isinstance(g, str) or gateways.get(g, {}).get('State') != 'available'
                   for g in (gateway, destination_gateway))):
        return finish('UNKNOWN', 'ENDPOINT_TGW_NOT_CONFIRMED' if chain else 'SHARED_TGW_NOT_CONFIRMED')
    result['transit_gateway_id']=gateway
    if any(r.get('State')!='available' or not isinstance(r.get('Options'),dict) or r['Options'].get('ApplianceModeSupport')!='disable' for r in (aa,ba)):
        return finish('UNKNOWN','ATTACHMENT_STATE_OR_MODE_UNCONFIRMED')
    def attachment_subnet(inv, endpoint, attach):
        subnets={s['SubnetId']:s for s in inv['Subnets']}
        workload=subnets[endpoint['subnet_id']]; az=workload.get('AvailabilityZone')
        ids=attach.get('SubnetIds')
        if not isinstance(ids,list) or not ids or any(not isinstance(x,str) for x in ids) or len(ids)!=len(set(ids)) or any(x not in subnets for x in ids): return None
        if not isinstance(az,str) or not az: return None
        rows=[subnets[x] for x in ids if subnets[x].get('AvailabilityZone')==az and subnets[x].get('State')=='available']
        return rows[0]['SubnetId'] if len(rows)==1 else None
    asub,bsub=attachment_subnet(ai,source_wire,aa),attachment_subnet(bi,be,ba)
    if not asub or not bsub: return finish('UNKNOWN','SAME_AZ_ATTACHMENT_SUBNET_NOT_CONFIRMED')
    if private_nat is not None and asub in (ae['subnet_id'],source_wire['subnet_id']):
        return finish('UNKNOWN','PRIVATE_NAT_ATTACHMENT_SUBNET_NOT_DISTINCT')
    def direction(inv,other,ep,src,dst,target_subnet,dest):
        # These three lookups are independent configuration evidence. Never
        # infer traversal through an unexpected target from a later match.
        out=dict(source_attachment_id=src['TransitGatewayAttachmentId'],destination_attachment_id=dst['TransitGatewayAttachmentId'],destination_attachment_subnet_id=target_subnet,source_route=None,tgw_route_table_id=None,tgw_route=None,destination_local_route=None,source_gateway_confirmed=False,tgw_target_confirmed=False)
        def stop(status,reason): return dict(out,status=status,reason=reason)
        address = IPv4Address(dest)
        def lookup(owner,subnet):
            row=select_link_vpc_route(owner,subnet,address,prefix_lists=al if owner is ai else bl)
            if any(t.get('PropagatingVgws') for t in owner['RouteTables'] if t['RouteTableId']==row.get('route_table_id')):
                return dict(row,status='UNKNOWN',reason='ROUTE_PROPAGATION_NOT_IN_SCOPE')
            return row
        def certified_local(route):
            selected = route['selected_route']
            return ([k for k in TARGET_KEYS if k in selected] == ['GatewayId']
                    and selected['GatewayId'] == 'local'
                    and selected.get('DestinationCidrBlock') == other['Vpcs'][0]['CidrBlock'])
        local = lookup(other,target_subnet)
        if local['status'] == 'ACTIVE_ROUTE_CANDIDATE' and not certified_local(local):
            local = dict(local,status='UNKNOWN',reason='DESTINATION_ATTACHMENT_LOCAL_ROUTE_NOT_CONFIRMED')
        out['destination_local_route'] = local
        source = lookup(inv,ep['subnet_id'])
        source_gateway = src['TransitGatewayId']
        if source['status']=='ACTIVE_ROUTE_CANDIDATE':
            selected=source['selected_route']
            if [k for k in TARGET_KEYS if k in selected]!=['TransitGatewayId'] or selected['TransitGatewayId']!=source_gateway:
                source = dict(source,status='UNKNOWN',reason='SOURCE_ROUTE_NOT_SELECTED_TGW')
        out['source_route']=source
        out['source_gateway_confirmed']=source['status']=='ACTIVE_ROUTE_CANDIDATE'
        # Association is normalized from explicit evidence, not inferred from propagation.
        if chain:
            hops = _gateway_chain(src,dst,address,peers,gateways,tables,exports,doc['region'],prefix_context)
            last = hops[-1]
            out.update(gateway_hops=hops,tgw_route_table_id=hops[0]['route_table_id'],tgw_route=last['route_evidence'])
            gateway_status,gateway_reason=last['status'],last['reason']
        else:
            table_id, gateway_route, gateway_reason = _gateway_lookup(source_gateway,src,tables,exports,address,prefix_context)
            if gateway_route and gateway_route['status']=='ACTIVE_ROUTE_CANDIDATE' and gateway_route['selected_route']['attachment_ids']!=[dst['TransitGatewayAttachmentId']]:
                gateway_route=dict(gateway_route,status='UNKNOWN',reason='TGW_ROUTE_NOT_DESTINATION_ATTACHMENT')
                gateway_reason=gateway_route['reason']
            out.update(tgw_route_table_id=table_id,tgw_route=gateway_route)
            gateway_status=gateway_route['status'] if gateway_route else 'UNKNOWN'
        out['tgw_target_confirmed']=gateway_status=='ACTIVE_ROUTE_CANDIDATE'
        out['tgw_route_reason']=gateway_reason
        # First unresolved/blocked layer determines the directional result;
        # later independent evidence never overrides it.
        if source['status']!='ACTIVE_ROUTE_CANDIDATE': return stop(source['status'],source['reason'])
        if gateway_status!='ACTIVE_ROUTE_CANDIDATE': return stop(gateway_status,gateway_reason)
        if local['status']!='ACTIVE_ROUTE_CANDIDATE': return stop(local['status'],local['reason'])
        return stop('TGW_ROUTE_CANDIDATE','OBSERVED_TGW_PEERING_CHAIN' if chain else 'OBSERVED_SINGLE_TGW_ROUTE')
    req=direction(ai,bi,source_wire,aa,ba,bsub,destination_ip)
    resp=direction(bi,ai,be,ba,aa,asub,source_wire['private_ip'])
    result.update(request=req,response=resp,request_status=req['status'],response_status=resp['status'])
    blockers = (req['status'],resp['status'])
    if private_nat is not None:
        blockers += (result['private_nat_source_route']['status'],result['private_nat_return_route']['status'])
    if 'BLOCKED' in blockers: return finish('BLOCKED','STATIC_ROUTE_BLOCKER')
    if req['status']==resp['status']=='TGW_ROUTE_CANDIDATE':
        if private_nat is not None:
            if blockers[2:]!=('ALLOW_CANDIDATE','ALLOW_CANDIDATE'):
                return finish('UNKNOWN','PRIVATE_NAT_LOCAL_LEGS_UNCONFIRMED')
            return finish('BIDIRECTIONAL_ROUTE_CANDIDATE','CONDITIONAL_PRIVATE_NAT_TGW_ROUTES')
        return finish('BIDIRECTIONAL_ROUTE_CANDIDATE','OBSERVED_BIDIRECTIONAL_TGW_PEERING_CHAIN' if chain else 'OBSERVED_SINGLE_TGW_ROUTES')
    return finish('UNKNOWN','BIDIRECTIONAL_TGW_ROUTE_NOT_CONFIRMED')
