"""Bounded offline TGW TCP policy checks; no packet or runtime observation."""
import hashlib
import re
from ipaddress import IPv4Address, IPv4Network

from backend.aws.peering_evidence import _load, _timestamp
from backend.aws.policy_evidence import _acl, _sg, _port
from backend.aws.prefix_list_evidence import load_link_prefix_lists
from backend.aws.private_nat_evidence import read_private_nat_hypothesis
from backend.iac.plan_adapter import _read
from backend.aws.tgw_evidence import CHAIN_FORMAT, tgw_prefix_list_times, trace_transit_gateway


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
                        sg_reference_raw=None, private_nat_raw=None):
    if not _port(source_port) or not _port(destination_port):
        raise ValueError('Expected explicit TCP ports in 1..65535')
    nat_mode = private_nat_raw is not None
    private_nat = read_private_nat_hypothesis(private_nat_raw,(source_port,destination_port)) if nat_mode else None
    route = trace_transit_gateway(source_raw, destination_raw, tgw_raw, source_ip, destination_ip,
                                  source_prefix_list_raw=source_prefix_list_raw, destination_prefix_list_raw=destination_prefix_list_raw,
                                  private_nat=private_nat)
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

    def reserved(inv, ep):
        net=IPv4Network(next(s['CidrBlock'] for s in inv['Subnets'] if s['SubnetId']==ep['subnet_id']))
        ip=IPv4Address(ep['private_ip'])
        return int(ip)-int(net.network_address)<4 or ip==net.broadcast_address

    def add(rows, stage, evidence, active, ep=None, subnet=None):
        rows.append(dict(stage=stage,evaluation_mode=('CONDITIONAL_CHECK' if rows is response else 'PREDICTED_PATH') if active else 'INDEPENDENT_CHECK',
                         vpc_id=ep['vpc_id'] if ep else None, subnet_id=subnet or (ep['subnet_id'] if ep else None),
                         eni_id=ep['eni_id'] if ep and (subnet is None or subnet==ep['subnet_id']) else None, **evidence))
        return active and evidence['status'] in ('ALLOW_CANDIDATE','CONDITIONAL','NOT_APPLICABLE')

    def direction(rows,src,dst,si,di,r,rev,port,enabled):
        # Destination attachment subnet is recorded before each direction's route checks.
        sa,da=rev['destination_attachment_subnet_id'],r['destination_attachment_subnet_id']
        acl=lambda inv,sub,peer,egress: _acl(inv['NetworkAcls'],dict(subnet_id=sub),peer,egress,port)
        tracked=dict(status='CONDITIONAL',reason='REQUIRES_ESTABLISHED_TRACKED_REQUEST')
        skip=dict(status='NOT_APPLICABLE',reason='TGW_SAME_SUBNET_DESTINATION_NACL_NOT_EVALUATED')
        # Keep each route layer separate; a missing layer cannot be rendered as a pass.
        def route_step(key):
            layer=r.get(key)
            if not layer:
                return dict(status='UNKNOWN',reason=r.get('tgw_route_reason',r['reason']),route_evidence=None)
            status=layer['status']; reason=layer['reason']
            if status=='ACTIVE_ROUTE_CANDIDATE': status='ALLOW_CANDIDATE'
            elif status!='BLOCKED': status='UNKNOWN'
            return dict(status=status,reason=reason,route_evidence=layer,route_table_id=layer.get('route_table_id') or (r.get('tgw_route_table_id') if key=='tgw_route' else None))
        sr=route_step('source_route')
        dr=route_step('destination_local_route')
        if da==dst['subnet_id'] and dr['status']!='ALLOW_CANDIDATE':
            skip=dict(status='UNKNOWN',reason='TGW_SAME_SUBNET_NACL_APPLICABILITY_UNCONFIRMED')
        reply=rows is response
        def sg(inv,ep,peer,egress):
            def match(gid,i,j,pair):
                if reply or egress or r['status']!='TGW_ROUTE_CANDIDATE' or any(x['status']!='ALLOW_CANDIDATE' for x in (sr,dr)): return None
                key=('source' if inv is ai else 'destination',gid,'ingress',i,j)
                ref=reference_map.get(key)
                if ref is None or pair!={'GroupId':ref} or ref not in peer['security_group_ids'] or not ep.get('eni_id') or not peer.get('eni_id') or ep['eni_id']==peer['eni_id']: return None
                return dict(referenced_group_id=ref,peer_eni_id=peer['eni_id'],peer_private_ip=peer['private_ip'],reference_scope='DIRECT_SINGLE_TGW_PRIVATE_ENI',transit_gateway_id=route['transit_gateway_id'],reference_evidence_identity=reference_summary['input_identity'],reference_pair_index=j)
            return _sg({g['GroupId']:g for g in inv['SecurityGroups']},ep,peer,egress,port,prefix_lists=al if inv is ai else bl,peer_reference=match if reference_map else None)
        tgw_steps = []
        for seq, hop in enumerate(r.get('gateway_hops', ()), 1):
            details = {**hop, 'status': 'ALLOW_CANDIDATE' if hop['status'] == 'ACTIVE_ROUTE_CANDIDATE' else hop['status']}
            tgw_steps.append((f'TGW_ROUTE_HOP_{seq}', details, None, None))
        if not tgw_steps:
            tgw_steps.append(('TGW_ROUTE', route_step('tgw_route'),src,sa))
        steps=[('SOURCE_SG_EGRESS',tracked if reply else sg(si,src,dst,True),src,None),
               ('SOURCE_WORKLOAD_NACL_EGRESS',acl(si,src['subnet_id'],dst,True),src,None),
               ('SOURCE_VPC_ROUTE',sr,src,None),
               # AWS applies attachment ingress (original source IP) on traffic toward TGW.
               ('SOURCE_ATTACHMENT_NACL_INGRESS',acl(si,sa,src,False),src,sa),
               *tgw_steps,
               ('DESTINATION_ATTACHMENT_LOCAL_ROUTE',dr,dst,da),
               # AWS: no NACL evaluation from TGW to instance in same subnet.
               ('DESTINATION_ATTACHMENT_NACL_EGRESS',skip if da==dst['subnet_id'] else acl(di,da,dst,True),dst,da),
               ('DESTINATION_WORKLOAD_NACL_INGRESS',skip if da==dst['subnet_id'] else acl(di,dst['subnet_id'],src,False),dst,None),
               ('DESTINATION_SG_INGRESS',tracked if reply else sg(di,dst,src,False),dst,None)]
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
    elif reserved(ai,ae) or reserved(bi,be):
        add(request,'TGW_SCOPE',dict(status='UNKNOWN',reason='AWS_RESERVED_SUBNET_ADDRESS'),True)
        req,stop='UNKNOWN','TGW_SCOPE'; resp,rstop='NOT_EVALUATED',None
    else:
        tg_source = wire if nat_mode else ae
        reply_port = assumption['translated_source_port'] if nat_mode else source_port
        req,stop=direction(request,tg_source,be,ai,bi,route['request'],route['response'],destination_port,True)
        resp,rstop=direction(response,be,tg_source,bi,ai,route['response'],route['request'],reply_port,req=='CONDITIONAL_CANDIDATE')
        if nat_mode:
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
