"""Offline TCP constraints for two directly peered IPv4 VPCs."""
import hashlib
import re
from ipaddress import IPv4Address, IPv4Network

from backend.aws.peering_evidence import trace_direct_peering, _load, _timestamp
from backend.aws.policy_evidence import _acl, _sg, _port
from backend.aws.prefix_list_evidence import load_link_prefix_lists
from backend.iac.plan_adapter import _read


def _reference_evidence(raw, route, a, b, ai, bi, link, prefix_raws):
    """Narrow, normalized, separately collected metadata; not an authenticated AWS export.

    Every row binds to the exact inventory rule/pair index; the inventory itself
    intentionally remains redacted. The public summary never returns account IDs.
    """
    if raw is None:
        return {}, None
    if not isinstance(raw,bytes) or len(raw)>5*1024*1024:
        raise ValueError('Invalid peering SG reference evidence size/type')
    doc=_read(raw)
    keys={'format','source_input_identity','destination_input_identity','peering_input_identity','region','collected_at','records'}
    if not isinstance(doc,dict) or set(doc)!=keys or doc['format']!='cloudpath-peering-sg-references-v1':
        raise ValueError('Invalid peering SG reference evidence envelope')
    times=[_timestamp(x) for x in (doc['collected_at'],a['collected_at'],b['collected_at'],link['collected_at'])]
    for item in prefix_raws:
        if item is not None: times.append(_timestamp(_read(item)['collected_at']))
    gap=(max(times)-min(times)).total_seconds()
    summary=dict(input_identity='sha256-peering-sg-references-v1:'+hashlib.sha256(raw).hexdigest(),time_gap_seconds=gap,status='UNRESOLVED',reason=None,matched_records=0,live_observation=False)
    records=doc['records']
    if not isinstance(records,list) or len(records)>3000: raise ValueError('Invalid peering SG reference record count')
    account=lambda x:isinstance(x,str) and re.fullmatch(r'[0-9]{12}',x) is not None
    identifier=lambda x,p:isinstance(x,str) and re.fullmatch(p+r'-[0-9a-f]{8,17}',x) is not None
    expected={'side','group_id','group_owner_id','direction','rule_index','pair_index','referenced_group_id','referenced_group_owner_id','referenced_vpc_id','peering_id','peering_status'}
    seen=set()
    for rec in records:
        if (not isinstance(rec,dict) or set(rec)!=expected or rec['side'] not in ('source','destination') or rec['direction'] not in ('ingress','egress') or
            not all(type(rec[k]) is int and 0<=rec[k]<=3000 for k in ('rule_index','pair_index')) or
            not all(account(rec[k]) for k in ('group_owner_id','referenced_group_owner_id')) or
            not all(identifier(rec[k],p) for k,p in (('group_id','sg'),('referenced_group_id','sg'),('referenced_vpc_id','vpc'),('peering_id','pcx'))) or not isinstance(rec['peering_status'],str)):
            raise ValueError('Invalid peering SG reference record')
        key=tuple(rec[k] for k in ('side','group_id','direction','rule_index','pair_index'))
        if key in seen: raise ValueError('Duplicate peering SG reference record')
        seen.add(key)
    def unresolved(reason):
        return {},dict(summary,reason=reason)
    if any(doc[k]!=route[k] for k in ('source_input_identity','destination_input_identity','peering_input_identity')) or doc['region']!=a['region'] or a['region']!=b['region']:
        return unresolved('PEERING_SG_REFERENCE_IDENTITY_MISMATCH')
    if gap>300: return unresolved('PEERING_SG_REFERENCE_TIME_GAP')
    if not route.get('request_route') or not route.get('response_route'):
        return unresolved('PEERING_SCOPE_UNCONFIRMED')
    # The link's owner evidence is deliberately independent of the redacted inventory.
    row=next((r for r in link['VpcPeeringConnections'] if r.get('VpcPeeringConnectionId')==route['peering_id']),None)
    if row is None or row.get('Status',{}).get('Code')!='active': return unresolved('PEERING_SCOPE_UNCONFIRMED')
    owners={r['VpcId']:r.get('OwnerId') for r in (row['RequesterVpcInfo'],row['AccepterVpcInfo'])}
    if not all(account(owners.get(m['vpc_id'])) for m in (a,b)): return unresolved('PEERING_OWNER_UNCONFIRMED')
    av={g['GroupId']:g for g in ai['SecurityGroups']};bv={g['GroupId']:g for g in bi['SecurityGroups']}
    if set(av)&set(bv): return unresolved('PEERING_SG_GROUP_ID_AMBIGUOUS')
    out={}
    for rec in records:
        left,right,local,remote=(av,bv,a,b) if rec['side']=='source' else (bv,av,b,a)
        g=left.get(rec['group_id']); ref=right.get(rec['referenced_group_id'])
        if not g or not ref or g.get('VpcId')!=local['vpc_id'] or ref.get('VpcId')!=remote['vpc_id']: continue
        rules=g['IpPermissionsEgress' if rec['direction']=='egress' else 'IpPermissions']
        i,j=rec['rule_index'],rec['pair_index']
        if i>=len(rules) or j>=len(rules[i].get('UserIdGroupPairs',[])): continue
        if rules[i]['UserIdGroupPairs'][j]!={'GroupId':rec['referenced_group_id']}: continue
        if (rec['group_owner_id']!=owners[local['vpc_id']] or rec['referenced_group_owner_id']!=owners[remote['vpc_id']] or rec['referenced_vpc_id']!=remote['vpc_id'] or rec['peering_id']!=route['peering_id'] or rec['peering_status']!='active'): continue
        out[tuple(rec[k] for k in ('side','group_id','direction','rule_index','pair_index'))]=rec['referenced_group_id']
    return out,dict(summary,status='NORMALIZED_EVIDENCE_CANDIDATE' if out else 'UNRESOLVED',reason=None if out else 'NO_CORRELATED_PEERING_SG_REFERENCE',matched_records=len(out))


def analyze_peering_session(source_raw, destination_raw, peering_raw, source_ip,
                            destination_ip, source_port, destination_port, *, source_prefix_list_raw=None, destination_prefix_list_raw=None, sg_reference_raw=None):
    if not _port(source_port) or not _port(destination_port):
        raise ValueError('Expected explicit TCP ports in 1..65535')
    route = trace_direct_peering(source_raw, destination_raw, peering_raw, source_ip, destination_ip, source_prefix_list_raw=source_prefix_list_raw, destination_prefix_list_raw=destination_prefix_list_raw)
    aid, a, ai = _load(source_raw)
    bid, b, bi = _load(destination_raw)
    (al, bl), _ = load_link_prefix_lists(source_prefix_list_raw, destination_prefix_list_raw, aid, bid, a, b, _read(peering_raw)['collected_at'])
    reference_map,reference_summary=_reference_evidence(sg_reference_raw,route,a,b,ai,bi,_read(peering_raw),(source_prefix_list_raw,destination_prefix_list_raw))
    ae, be = route['source_endpoint'], route['destination_endpoint']
    request, response = [], []
    result = dict(analysis_type='STATIC_AWS_DIRECT_PEERING_TCP_CONSTRAINTS',
                  source_input_identity=route['source_input_identity'],
                  destination_input_identity=route['destination_input_identity'],
                  peering_input_identity=route['peering_input_identity'],
                  scenario=dict(source_ip=source_ip,destination_ip=destination_ip,
                                source_port=source_port,destination_port=destination_port,protocol='tcp'),
                  route=route,request=request,response=response,live_observation=False,
                  limitations=['Uploaded snapshots are unauthenticated, non-atomic; 300s time heuristic only.',
                               'Same-region direct peering, primary IPv4 and single-ENI EC2 only.',
                               'SG references and prefix list contents unresolved; CIDR rules only.',
                               'Reply assumes delivered request and tracked TCP connection.',
                               'Host, application, VPC BPA, gateway ingress routing and live state unverified.',
                               'No AWS API calls or packet transmission.'])
    if source_prefix_list_raw is not None or destination_prefix_list_raw is not None:
        result['limitations'][2] = 'SG references remain unresolved; inventory-bound IPv4 prefix lists supported for SG and VPC routes only; runtime tracking unverified.'

    if reference_summary is not None:
        result['sg_reference_evidence']=reference_summary
        result['limitations'][2]='Direct same-region peering SG reference candidates require separately bound owner, rule and link metadata; missing or unsupported references unresolved.'

    def reserved(inv, ep):
        subnet = next(s for s in inv['Subnets'] if s['SubnetId']==ep['subnet_id'])
        net=IPv4Network(subnet['CidrBlock']); ip=IPv4Address(ep['private_ip'])
        return int(ip)-int(net.network_address)<4 or ip==net.broadcast_address
    def add(rows,stage,evidence,active,ep=None):
        mode=('CONDITIONAL_CHECK' if rows is response else 'PREDICTED_PATH') if active else 'INDEPENDENT_CHECK'
        rows.append(dict(stage=stage,evaluation_mode=mode,vpc_id=ep['vpc_id'] if ep else None,
                         subnet_id=ep['subnet_id'] if ep else None,eni_id=ep['eni_id'] if ep else None,
                         **evidence))
        return active and evidence['status'] in ('ALLOW_CANDIDATE','CONDITIONAL')
    def run(rows,src,dst,si,di,lookup,port,enabled):
        reply=rows is response
        tracked=dict(status='CONDITIONAL',reason='REQUIRES_ESTABLISHED_TRACKED_REQUEST')
        re=dict(lookup)
        re['status']='ALLOW_CANDIDATE' if lookup['status']=='PEERING_ROUTE_CANDIDATE' else lookup['status']
        table=next((t for t in si['RouteTables'] if t['RouteTableId']==lookup.get('route_table_id')), {})
        if table.get('PropagatingVgws'):
            re.update(status='UNKNOWN',reason='ROUTE_PROPAGATION_NOT_IN_SCOPE')
        def sg(inv,ep,peer,egress):
            def match(gid,i,j,pair):
                if reply or re['status']!='ALLOW_CANDIDATE': return None
                key=('source' if inv is ai else 'destination',gid,'egress' if egress else 'ingress',i,j)
                ref=reference_map.get(key)
                if ref is None or pair!={'GroupId':ref} or ref not in peer['security_group_ids'] or not ep.get('eni_id') or not peer.get('eni_id') or ep['eni_id']==peer['eni_id']: return None
                return dict(referenced_group_id=ref,peer_eni_id=peer['eni_id'],peer_private_ip=peer['private_ip'],reference_scope='DIRECT_SAME_REGION_PEERING_PRIVATE_ENI',peering_id=route['peering_id'],reference_evidence_identity=reference_summary['input_identity'],reference_pair_index=j)
            return _sg({g['GroupId']:g for g in inv['SecurityGroups']},ep,peer,egress,port,prefix_lists=al if inv is ai else bl,peer_reference=match if reference_map else None)
        steps=[('SOURCE_SG_EGRESS',tracked if reply else sg(si,src,dst,True),src),
               ('SOURCE_NACL_EGRESS',_acl(si['NetworkAcls'],src,dst,True,port),src),
               ('PEERING_ROUTE',re,src),
               ('DESTINATION_NACL_INGRESS',_acl(di['NetworkAcls'],dst,src,False,port),dst),
               ('DESTINATION_SG_INGRESS',tracked if reply else sg(di,dst,src,False),dst)]
        active=enabled; stop=None; status='CONDITIONAL_CANDIDATE' if enabled else 'NOT_EVALUATED'
        for stage,evidence,ep in steps:
            was=active; active=add(rows,stage,evidence,active,ep=ep)
            if was and not active:
                stop=stage; status='BLOCKED' if evidence['status']=='BLOCKED' else 'UNKNOWN'
        return status,stop
    if not route['request_route'] or not route['response_route'] or not ae or not be:
        add(request,'PEERING_SCOPE',dict(status='UNKNOWN',reason=route['reason']),True)
        req,stop='UNKNOWN','PEERING_SCOPE'; resp,rstop='NOT_EVALUATED',None
    elif reserved(ai,ae) or reserved(bi,be):
        add(request,'PEERING_SCOPE',dict(status='UNKNOWN',reason='AWS_RESERVED_SUBNET_ADDRESS'),True)
        req,stop='UNKNOWN','PEERING_SCOPE'; resp,rstop='NOT_EVALUATED',None
    else:
        req,stop=run(request,ae,be,ai,bi,route['request_route'],destination_port,True)
        resp,rstop=run(response,be,ae,bi,ai,route['response_route'],source_port,req=='CONDITIONAL_CANDIDATE')
    return dict(result,request_status=req,response_status=resp,first_request_stop=stop,
                conditional_first_response_stop=rstop,session_status='BLOCKED' if req=='BLOCKED' else 'UNKNOWN',
                response_assumptions=['REQUEST_DELIVERY_PREDICTED','TCP_REPLY_CONNECTION_TRACKED'])
