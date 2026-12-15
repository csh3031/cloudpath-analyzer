"""Conditional ELB-to-awsvpc Task network legs, with explicit node evidence."""
import hashlib
from ipaddress import IPv4Address, IPv4Network
from backend.aws.ecs_service_evidence import inspect_ecs_service
from backend.aws.endpoint_evidence import lookup_observed_endpoint
from backend.aws.peering_evidence import _load, _timestamp, _primary_only
from backend.aws.policy_evidence import _sg, _acl, _port, _protocol, _range
from backend.aws.prefix_list_evidence import load_prefix_lists
from backend.aws.local_delivery_evidence import same_subnet_delivery, subnet_policy
from backend.aws.route_evidence import lookup_observed_route, select_subnet_ipv4_route
from backend.aws.translation_evidence import _public, _public_claims
from backend.aws.egress_evidence import _TARGETS
from backend.aws.snapshot import FORMAT_V2
from backend.aws.load_balancer_evidence import _id, _arn
from backend.iac.plan_adapter import _read

FORMAT='cloudpath-ecs-elb-node-path-v1'


def inspect_ecs_elb_paths(inventory_raw, ecs_raw, service_raw, elbv2_raw, health_raw, node_raw,
                          service_arn, load_balancer_id, listener_port, client_ip, *,
                          node_eni_id, client_port, backend_source_port, health_source_port,
                          rules_raw=None, host=None, path=None, attributes_raw=None, prefix_list_raw=None,
                          external_client=False, allow_partial_targets=False):
    """Node-specific conditional checks; no actual LB target selection or session guarantee."""
    if type(external_client) is not bool or type(allow_partial_targets) is not bool:
        raise ValueError('Expected explicit boolean for ELB path options')
    if not all(_port(p) for p in (client_port,backend_source_port,health_source_port)):
        raise ValueError('Expected explicit TCP ports 1..65535')
    if not isinstance(node_eni_id,str): raise ValueError('Expected node ENI ID')
    service=inspect_ecs_service(inventory_raw,ecs_raw,service_raw,elbv2_raw,health_raw,
                               service_arn,load_balancer_id,listener_port,client_ip,
                               rules_raw=rules_raw,host=host,path=path,attributes_raw=attributes_raw)
    identity,meta,inv=_load(inventory_raw); elb=_read(elbv2_raw); doc=_read(node_raw)
    if set(doc)!={'format','collected_at','inventory_identity','elbv2_input_identity','complete','load_balancer_arn','nodes','health_check','alb_cross_zone_enabled'} or doc['format']!=FORMAT:
        raise ValueError('Invalid ECS ELB node path wrapper')
    if not isinstance(doc['nodes'],list) or not 1<=len(doc['nodes'])<=100: raise ValueError('Invalid node evidence list')
    nodes={}
    for row in doc['nodes']:
        if not isinstance(row,dict) or set(row)!={'eni_id','private_ip','subnet_id'} or not all(isinstance(v,str) for v in row.values()) or row['eni_id'] in nodes:
            raise ValueError('Invalid or duplicate node record')
        IPv4Address(row['private_ip']); nodes[row['eni_id']]=row
    hc=doc['health_check']
    if not isinstance(hc,dict) or set(hc)!={'target_group_arn','enabled','protocol','port','path'}: raise ValueError('Invalid health configuration')
    _arn(hc['target_group_arn'],'targetgroup'); _arn(doc['load_balancer_arn'],'loadbalancer')
    if doc['alb_cross_zone_enabled'] is not None and type(doc['alb_cross_zone_enabled']) is not bool: raise ValueError('Invalid ALB cross-zone assertion')
    times=[meta['collected_at'],*(_read(r)['collected_at'] for r in (ecs_raw,service_raw,elbv2_raw,health_raw,node_raw,rules_raw,attributes_raw) if r is not None)]
    stamps=[_timestamp(t) for t in times]; gap=(max(stamps)-min(stamps)).total_seconds()
    out=dict(analysis_type='STATIC_AWS_ECS_ELB_PATH_CONSTRAINTS',input_identity=identity,
             node_input_identity='sha256-ecs-elb-node-path-v1:'+hashlib.sha256(node_raw).hexdigest(),
             service_correlation=service,time_gap_seconds=gap,node=None,client=None,frontend=None,targets=[],
             target_selection='NOT_EVALUATED',session_status='UNKNOWN',live_observation=False,
             limitations=['Offline asserted node-to-LB mapping; not authenticated or a runtime selection.',
                          'Internal IPv4 or explicitly selected internet-facing IPv4 ALB/NLB; same VPC backend, one selected node, conditional same-subnet delivery.',
                          'ALB and NLB backend tuples are conditional; preserved IPv4 uses original client address for target CIDR/NACL and separately correlated NLB SG references.',
                          'SG refs require confirmed direct local ENI membership; prefix lists optional version-bound evidence.',
                          'Frontend/backend/health checks are separate; no DNS, TLS, application, actual health or tracked state verification.'])
    def finish(reason,status='UNKNOWN'): return dict(out,status=status,reason=reason)
    partial = allow_partial_targets and service['reason'] == 'SERVICE_REGISTRATIONS_PARTIALLY_UNCONFIRMED'
    if service['status']!='SERVICE_ELB_CORRELATION_CANDIDATE' and not partial:
        return finish('SERVICE_CORRELATION_UNCONFIRMED')
    base=service['elb_analysis']['configuration']; lb=base['load_balancer']; kind=lb['type']
    if not _primary_only(inv['Vpcs'][0]) or inv['Vpcs'][0].get('State')!='available': return finish('INTERNAL_PRIMARY_VPC_SCOPE_REQUIRED')
    if external_client:
        if lb['scheme']!='internet-facing' or kind not in ('application','network'): return finish('EXTERNAL_IPV4_ALB_SCOPE_REQUIRED')
        out['limitations'].append('External client is hypothetical; public association, IGW and local rules are configuration only. External routing, DNS, VPC Block Public Access, edge appliances and actual node selection are unverified.')
    elif lb['scheme']!='internal': return finish('INTERNAL_PRIMARY_VPC_SCOPE_REQUIRED')
    matches=[x for x in elb['LoadBalancers'] if _id(x['LoadBalancerArn'])==load_balancer_id]
    if len(matches)!=1 or matches[0]['LoadBalancerArn']!=doc['load_balancer_arn'] or doc['inventory_identity']!=identity or doc['elbv2_input_identity']!=base['elbv2_input_identity'] or doc['complete'] is not True:
        return finish('NODE_EVIDENCE_IDENTITY_OR_COMPLETENESS_UNCONFIRMED')
    if gap>300: return finish('SNAPSHOT_TIME_GAP')
    if hc['target_group_arn']!=service['service_binding']['target_group_arn']: return finish('HEALTH_GROUP_IDENTITY_MISMATCH')
    groups={g['GroupId']:g for g in inv['SecurityGroups']}; ids=matches[0].get('SecurityGroups')
    if not isinstance(ids,list) or not all(isinstance(g,str) and g in groups for g in ids) or len(ids)!=len(set(ids)) or (kind=='application' and not ids): return finish('LB_SECURITY_GROUPS_UNCONFIRMED')
    subnets={s['SubnetId']:s for s in inv['Subnets']}; zones={s['subnet_id']:s['availability_zone'] for s in lb['subnets']}; primary=IPv4Network(inv['Vpcs'][0]['CidrBlock'])
    def endpoint_valid(e):
        ip=IPv4Address(e['private_ip']); candidates=[s for s in subnets.values() if ip in IPv4Network(s['CidrBlock'])]
        if len(candidates)!=1 or candidates[0]['SubnetId']!=e['subnet_id'] or candidates[0].get('State')!='available': return False
        net=IPv4Network(candidates[0]['CidrBlock']); return net.subnet_of(primary) and int(ip)-int(net.network_address)>=4 and ip!=net.broadcast_address
    def correlate(row):
        candidates=[e for e in inv['NetworkInterfaces'] if e.get('NetworkInterfaceId')==row['eni_id']]
        owners=[e for e in inv['NetworkInterfaces'] if e.get('PrivateIpAddress')==row['private_ip'] or any(a.get('PrivateIpAddress')==row['private_ip'] for a in e.get('PrivateIpAddresses',[]))]
        if len(candidates)!=1 or owners!=candidates or row['subnet_id'] not in zones: return None
        e=candidates[0]; addr=e.get('PrivateIpAddresses',[]); attached=e.get('Attachment',{})
        if (e.get('SubnetId')!=row['subnet_id'] or e.get('PrivateIpAddress')!=row['private_ip'] or len(addr)!=1 or addr[0].get('PrivateIpAddress')!=row['private_ip'] or addr[0].get('Primary') is not True or e.get('Status')!='in-use' or e.get('RequesterManaged') is not True or e.get('InterfaceType')!=('load_balancer' if kind=='application' else 'network_load_balancer') or attached.get('InstanceId') or (not external_client and (e.get('Association') or addr[0].get('Association')))): return None
        eni_groups=[g['GroupId'] for g in e['Groups']]
        if sorted(eni_groups)!=sorted(ids): return None
        candidate=dict(row,security_group_ids=ids,availability_zone=zones[row['subnet_id']],status='LB_NODE_ENI_CORRELATION_CANDIDATE')
        return candidate if endpoint_valid(candidate) else None
    if node_eni_id not in nodes: return finish('SELECTED_NODE_NOT_IN_EVIDENCE')
    node=correlate(nodes[node_eni_id])
    if node is None: return finish('LB_NODE_ENI_UNCONFIRMED')
    out['node']=node
    if external_client:
        if (not _public(client_ip) or IPv4Address(client_ip) in primary
                or any(IPv4Address(client_ip) in IPv4Network(s['CidrBlock']) for s in subnets.values())
                or _public_claims(inv,client_ip)
                or any(a.get('PublicIp')==client_ip for g in inv['NatGateways'] for a in g.get('NatGatewayAddresses',[]))):
            return finish('EXTERNAL_CLIENT_PUBLIC_IPV4_SCOPE_UNCONFIRMED')
        client=dict(status='HYPOTHETICAL_EXTERNAL_CLIENT',private_ip=client_ip,public_ip=client_ip)
    else:
        client=lookup_observed_endpoint(inventory_raw,client_ip)
        if client['status']!='ENDPOINT_CANDIDATE' or not endpoint_valid(client):
            out['client']=client;return finish('CLIENT_ENDPOINT_UNCONFIRMED')
    out['client']=client
    prefix_lists,prefix_summary=load_prefix_lists(prefix_list_raw,identity,meta['region'],meta['collected_at'],additional_times=times[1:])
    if prefix_summary is not None: out['prefix_list_evidence']=prefix_summary
    def flow(a,b,sport,dport,scope,*,preserved_peer=None):
        result=dict(scope=scope,source_ip=a['private_ip'],destination_ip=b['private_ip'],source_port=sport,destination_port=dport,request=[],response=[],request_status='UNKNOWN',response_status='NOT_EVALUATED',first_request_stop=None,conditional_first_response_stop=None)
        if preserved_peer is not None:
            result.update(source_ip=preserved_peer['private_ip'],forwarding_node_ip=a['private_ip'],source_port_mapping='NOT_EVALUATED',return_mapping='CONDITIONAL_MANAGED_NLB_REVERSE_PATH',runtime_mapping_observed=False)
        if a['eni_id']==b['eni_id'] or a['private_ip']==b['private_ip']:
            result.update(first_request_stop='PATH_SCOPE',request=[dict(stage='PATH_SCOPE',status='UNKNOWN',reason='DISTINCT_ENDPOINTS_REQUIRED',evaluation_mode='PREDICTED_PATH')]); return result
        if preserved_peer is not None and a['subnet_id']==b['subnet_id']:
            result.update(first_request_stop='PATH_SCOPE',request=[dict(stage='PATH_SCOPE',status='UNKNOWN',reason='NLB_PRESERVED_SAME_SUBNET_BOUNDARY_UNCONFIRMED',evaluation_mode='PREDICTED_PATH')]);return result
        if a['subnet_id']==b['subnet_id'] and any(same_subnet_delivery(inv,x,y,prefix_lists=prefix_lists if prefix_list_raw is not None else None)['status']!='ALLOW_CANDIDATE' for x,y in ((a,b),(b,a))):
            result.update(first_request_stop='PATH_SCOPE',request=[dict(stage='PATH_SCOPE',status='UNKNOWN',reason='SAME_SUBNET_NORMAL_LOCAL_CONFIGURATION_UNCONFIRMED',evaluation_mode='PREDICTED_PATH')]); return result
        def direction(start,end,port,reply,enabled):
            same=start['subnet_id']==end['subnet_id']; local=same_subnet_delivery(inv,start,end,prefix_lists=prefix_lists if prefix_list_raw is not None else None) if same else {}
            r=local if same else lookup_observed_route(inventory_raw,start['subnet_id'],end['private_ip'],prefix_lists=prefix_lists if prefix_list_raw is not None else None)
            if not same and any(t.get('PropagatingVgws') for t in inv['RouteTables'] if t['RouteTableId']==r.get('route_table_id')):
                r=dict(r,status='UNKNOWN',reason='ROUTE_PROPAGATION_NOT_IN_SCOPE')
            direct=r['status'] in ('LOCAL_CANDIDATE','ALLOW_CANDIDATE') and not any(t.get('PropagatingVgws') for t in inv['RouteTables'] if t['RouteTableId']==r.get('route_table_id'))
            def sg(ep,peer,egress):
                if not ep['security_group_ids']: return dict(status='NOT_APPLICABLE',reason='EXPLICIT_NLB_WITHOUT_SG')
                if reply: return dict(status='CONDITIONAL',reason='REQUIRES_ESTABLISHED_TRACKED_REQUEST')
                return _sg(groups,ep,peer,egress,port,direct_same_vpc=direct,prefix_lists=prefix_lists)
            # NLB node policy and target packet-source policy are distinct. Do not
            # equate a preserved client tuple with a direct client-to-target VPC route.
            source_acl_peer=dict(end,private_ip=preserved_peer['private_ip']) if preserved_peer is not None and reply else end
            dest_acl_peer=dict(start,private_ip=preserved_peer['private_ip']) if preserved_peer is not None and not reply else start
            target_sg=sg(end,start,False)
            if preserved_peer is not None and not reply:
                # _sg tests CIDR/PrefixList against the actual candidate source IP;
                # only the positively correlated NLB ENI supplies SG membership.
                ref_peer=dict(start,private_ip=preserved_peer['private_ip'])
                target_sg=_sg(groups,end,ref_peer,False,port,direct_same_vpc=direct and bool(start['security_group_ids']),prefix_lists=prefix_lists)
                if target_sg['reason']=='MATCHING_DIRECT_PEER_SG_REFERENCE':
                    target_sg.update(reason='MATCHING_NLB_PRESERVED_CLIENT_SG_REFERENCE',peer_private_ip=start['private_ip'],packet_source_ip=preserved_peer['private_ip'],reference_scope='CORRELATED_SAME_VPC_NLB_TARGET')
                elif target_sg['status']=='BLOCKED' and not preserved_peer.get('public_ip'):
                    # Non-NLB source SG reference behavior is not established by this model.
                    if any(rule.get('UserIdGroupPairs') and _protocol(rule['IpProtocol']) is not False and (str(rule['IpProtocol'])=='-1' or _range(rule.get('FromPort'),rule.get('ToPort'),port) is not False) for gid in end['security_group_ids'] for rule in groups[gid]['IpPermissions']):
                        target_sg=dict(target_sg,status='UNKNOWN',reason='NLB_PRESERVED_OTHER_SG_REFERENCE_UNCONFIRMED')
            route_detail=dict(status='ALLOW_CANDIDATE' if direct else 'BLOCKED' if r['status']=='BLOCKED' else 'UNKNOWN',reason=r['reason'] if direct or r['status']!='LOCAL_CANDIDATE' else 'PROPAGATION_UNCONFIRMED',route_evidence=r)
            if preserved_peer is not None and reply:
                # Reverse NLB-managed mapping is not a literal target-to-client route lookup.
                route_detail.update(status='CONDITIONAL' if direct else 'UNKNOWN',reason='NLB_MANAGED_REVERSE_LOCAL_CONFIGURATION_GUARD' if direct else 'NLB_MANAGED_REVERSE_SCOPE_UNCONFIRMED')
            rows=[('SOURCE_SG_EGRESS',sg(start,end,True)),('SOURCE_NACL_EGRESS',subnet_policy(_acl,inv,start,source_acl_peer,True,port,local)),('LOCAL_ROUTE',route_detail),('DESTINATION_NACL_INGRESS',subnet_policy(_acl,inv,end,dest_acl_peer,False,port,local)),('DESTINATION_SG_INGRESS',target_sg)]
            active=enabled;status='CONDITIONAL_CANDIDATE' if enabled else 'NOT_EVALUATED';stop=None;checks=[]
            for stage,detail in rows:
                checks.append(dict(detail,stage=stage,evaluation_mode=('CONDITIONAL_CHECK' if reply else 'PREDICTED_PATH') if active else 'INDEPENDENT_CHECK'))
                if active and detail['status'] not in ('ALLOW_CANDIDATE','NOT_APPLICABLE','CONDITIONAL'):
                    status='BLOCKED' if detail['status']=='BLOCKED' else 'UNKNOWN';stop=stage;active=False
            return checks,status,stop
        result['request'],result['request_status'],result['first_request_stop']=direction(a,b,dport,False,True)
        result['response'],result['response_status'],result['conditional_first_response_stop']=direction(b,a,sport,True,result['request_status']=='CONDITIONAL_CANDIDATE')
        return result
    def external_frontend():
        # A node's private ENI correlation does not prove its public mapping.
        eni=next(e for e in inv['NetworkInterfaces'] if e['NetworkInterfaceId']==node['eni_id'])
        a=eni['PrivateIpAddresses'][0].get('Association',{}); top=eni.get('Association',{})
        public=a.get('PublicIp')
        mapping_ok=(_read(inventory_raw)['format']==FORMAT_V2 and _public(public)
                    and top.get('PublicIp')==public and not any(x.get('CarrierIp') or x.get('CustomerOwnedIp') for x in (a,top))
                    and _public_claims(inv,public)=={node['eni_id']}
                    and not any(x.get('PublicIp')==public for g in inv['NatGateways'] for x in g.get('NatGatewayAddresses',[])))
        mapping=dict(status='ALLOW_CANDIDATE' if mapping_ok else 'UNKNOWN',
                     reason='OBSERVED_LB_ENI_PUBLIC_ADDRESS_CANDIDATE' if mapping_ok else 'LB_PUBLIC_ADDRESS_MAPPING_UNCONFIRMED',
                     public_ip=public if mapping_ok else None,private_ip=node['private_ip'])
        gateways=[g for g in inv['InternetGateways'] if any(a.get('VpcId')==meta['vpc_id'] for a in g.get('Attachments',[]))]
        igw=gateways[0] if len(gateways)==1 else None
        if igw and igw.get('Attachments')==[dict(VpcId=meta['vpc_id'],State='available')]:
            gid=igw['InternetGatewayId']
            edge=any(a.get('GatewayId')==gid for t in inv['RouteTables'] for a in t['Associations'])
            ingress=dict(status='UNKNOWN' if edge else 'ALLOW_CANDIDATE',reason='IGW_EDGE_ROUTE_NOT_IN_SCOPE' if edge else 'IGW_ATTACHMENT_CONFIGURATION_CANDIDATE',gateway_id=gid)
        else:
            gid=None; ingress=dict(status='UNKNOWN',reason='IGW_ATTACHMENT_UNCONFIRMED',gateway_id=None)
        route=select_subnet_ipv4_route(inv,node['subnet_id'],IPv4Address(client_ip),prefix_lists=prefix_lists if prefix_list_raw is not None else None)
        selected=route.get('selected_route') or {};targets=[k for k in _TARGETS if k in selected]
        if any(t.get('PropagatingVgws') for t in inv['RouteTables'] if t['RouteTableId']==route.get('route_table_id')):
            route=dict(route,status='UNKNOWN',reason='ROUTE_PROPAGATION_NOT_IN_SCOPE')
        elif route['status']=='ACTIVE_ROUTE_CANDIDATE':
            direct=gid is not None and targets==['GatewayId'] and selected['GatewayId']==gid
            route=dict(route,status='ALLOW_CANDIDATE' if direct else 'UNKNOWN',reason='DIRECT_IGW_RETURN_ROUTE_CANDIDATE' if direct else 'EXTERNAL_RETURN_ROUTE_TARGET_UNCONFIRMED')
        def stages(rows,reply=False,enabled=True):
            active=enabled; status='CONDITIONAL_CANDIDATE' if active else 'NOT_EVALUATED'; stop=None; checks=[]
            for name,detail in rows:
                checks.append(dict(detail,stage=name,evaluation_mode=('CONDITIONAL_CHECK' if reply else 'PREDICTED_PATH') if active else 'INDEPENDENT_CHECK'))
                if active and detail['status'] not in ('ALLOW_CANDIDATE','CONDITIONAL','NOT_APPLICABLE'):
                    status='BLOCKED' if detail['status']=='BLOCKED' else 'UNKNOWN';stop=name;active=False
            return checks,status,stop
        req,rs,stop=stages([('IGW_INGRESS_SCOPE',ingress),('LB_PUBLIC_ADDRESS_MAPPING',mapping),('DESTINATION_NACL_INGRESS',_acl(inv['NetworkAcls'],node,client,False,listener_port)),('DESTINATION_SG_INGRESS',_sg(groups,node,client,False,listener_port,direct_same_vpc=False,prefix_lists=prefix_lists) if node['security_group_ids'] else dict(status='NOT_APPLICABLE',reason='EXPLICIT_NLB_WITHOUT_SG'))])
        rep,ps,pstop=stages([('SOURCE_SG_EGRESS',dict(status='CONDITIONAL',reason='REQUIRES_ESTABLISHED_TRACKED_REQUEST') if node['security_group_ids'] else dict(status='NOT_APPLICABLE',reason='EXPLICIT_NLB_WITHOUT_SG')),('SOURCE_NACL_EGRESS',_acl(inv['NetworkAcls'],node,client,True,client_port)),('IGW_RETURN_ROUTE',route),('IGW_RETURN_MAPPING',mapping)],True,rs=='CONDITIONAL_CANDIDATE')
        return dict(scope='CONDITIONAL_EXTERNAL_CLIENT_TO_ALB_NODE' if kind=='application' else 'CONDITIONAL_EXTERNAL_CLIENT_TO_NLB_NODE',source_ip=client_ip,destination_ip=public if mapping_ok else None,destination_private_ip=node['private_ip'],source_port=client_port,destination_port=listener_port,request=req,response=rep,request_status=rs,response_status=ps,first_request_stop=stop,conditional_first_response_stop=pstop,external_runtime_status='UNKNOWN')
    out['frontend']=external_frontend() if external_client else flow(client,node,client_port,listener_port,'CONDITIONAL_CLIENT_TO_LB_NODE')
    fwd=service['elb_analysis']['forwarding']; preserve=kind=='network' and fwd['address_processing']['preserve_client_ip']
    cross=doc['alb_cross_zone_enabled'] if kind=='application' else fwd['cross_zone']['enabled']
    for reg in service['registrations']:
        ep=reg['endpoint'];port=reg['registered_port']; row=dict(task_arn=reg['task_arn'],endpoint=ep,registered_port=port,health_state=reg['health_state'],backend=None,health_check=None,backend_status='UNKNOWN',health_check_status='UNKNOWN',backend_reason=None,health_check_reason=None,composition_status='UNKNOWN');out['targets'].append(row)
        row.update({k:reg[k] for k in ('task_definition_arn','deployment_id','deployment_status') if k in reg})
        if reg['status']!='REGISTRATION_MATCH_CANDIDATE' or not ep or not endpoint_valid(ep) or ep['subnet_id'] not in zones and ep['availability_zone'] not in zones.values():
            row.update(backend_reason='TARGET_SCOPE_UNCONFIRMED',health_check_reason='TARGET_SCOPE_UNCONFIRMED');continue
        same_zone=node['availability_zone']==ep['availability_zone']
        if preserve: row['backend_source_ip_candidate']=client_ip
        if kind=='network' and fwd['proxy_protocol_v2']:
            row['backend_reason']='NLB_PROXY_PROTOCOL_SCOPE_UNSUPPORTED'
        elif not same_zone and cross is not True:
            row['backend_reason']='CROSS_ZONE_ELIGIBILITY_UNCONFIRMED'
        elif preserve and (client.get('eni_id')==ep['eni_id'] or client_ip==ep['private_ip'] or (client.get('instance_id') and any(e.get('NetworkInterfaceId')==ep['eni_id'] and e.get('Attachment',{}).get('InstanceId')==client['instance_id'] for e in inv['NetworkInterfaces']))):
            row['backend_reason']='NLB_PRESERVED_HAIRPIN_SCOPE_UNSUPPORTED'
        else:
            row['backend']=flow(node,ep,backend_source_port,port,'INDEPENDENT_CONDITIONAL_NLB_PRESERVED_CLIENT_TO_TASK' if preserve else 'INDEPENDENT_CONDITIONAL_LB_TO_TASK',preserved_peer=client if preserve else None);row['backend_status']=row['backend']['request_status'];row['backend_reason']=row['backend']['first_request_stop']
            if out['frontend']['request_status']=='CONDITIONAL_CANDIDATE' and out['frontend']['response_status']=='CONDITIONAL_CANDIDATE' and row['backend_status']=='CONDITIONAL_CANDIDATE' and row['backend']['response_status']=='CONDITIONAL_CANDIDATE': row['composition_status']='EXTERNAL_TWO_LEGS_CONDITIONAL_CANDIDATE' if external_client else 'TWO_LEGS_CONDITIONAL_CANDIDATE'
        hp=port if hc['port']=='traffic-port' else hc['port']; allowed=('HTTP','HTTPS') if kind=='application' else ('TCP','HTTP','HTTPS')
        if hc['enabled'] is not True or hc['protocol'] not in allowed or not _port(hp) or (hc['protocol'] in ('HTTP','HTTPS') and (not isinstance(hc['path'],str) or not hc['path'].startswith('/'))) or (hc['protocol']=='TCP' and hc['path'] is not None):
            row['health_check_reason']='HEALTH_CONFIGURATION_UNSUPPORTED';continue
        row['health_check']=flow(node,ep,health_source_port,hp,'INDEPENDENT_CONDITIONAL_HEALTH_CHECK');row['health_check_status']=row['health_check']['request_status'];row['health_check_reason']=row['health_check']['first_request_stop']
    return finish('INDEPENDENT_NODE_SPECIFIC_LEG_CHECKS','ECS_ELB_PATH_CONSTRAINTS_CANDIDATE')
