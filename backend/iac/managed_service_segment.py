"""Explicit hypothetical direct IPv4 service segments, never a live service path.

Only an unexpanded, single-provider root HCL declaration model is accepted.
Service IPs are assertions, not allocated addresses. Temporary model-only ENIs
let the existing session engine evaluate the exact same network policy rules.
No overlay is persisted or returned as inventory or a Terraform resource.
"""
from backend.analyzer.forwarding_analyzer import _endpoint, _ip, _subnet
from backend.analyzer.network_acl_analyzer import association
from backend.analyzer.routing_analyzer import find_route_table
from backend.analyzer.session_analyzer import analyze_session
from backend.iac.iam_policy_evaluation import _bounded_json, MAX_REQUEST
from backend.iac.managed_service_request import read_request
from backend.iac.managed_service_paths import _linked, _value, _TARGETS
from backend.iac.managed_services import project_hcl_services, LB, LISTENER, RULE, TG, ATTACH
from backend.iac.resource_address import resource_kind
from backend.iac.upload_snapshot import _module_direct_eligible
from backend.models.diagnostics import CommunicationScenario
from backend.models.infrastructure import InfrastructureResource
from backend.models.service_config import valid_port
import json

_NETWORK = frozenset('aws_vpc aws_subnet aws_instance aws_network_interface aws_security_group aws_security_group_rule aws_vpc_security_group_ingress_rule aws_vpc_security_group_egress_rule aws_network_acl aws_default_network_acl aws_network_acl_rule aws_network_acl_association aws_route_table aws_default_route_table aws_main_route_table_association aws_route_table_association aws_route'.split())
_SERVICES = frozenset((*LB, *LISTENER, *RULE, *TG, *ATTACH, 'aws_ecs_cluster', 'aws_ecs_service', 'aws_ecs_task_definition', 'aws_db_instance', 'aws_db_subnet_group'))
_FLAGS = {'complete_config', 'complete_nacl_config', 'complete_routing_config', 'assume_direct_private', 'assume_tracked_response'}


def read_segment(raw):
    req = _bounded_json(raw, MAX_REQUEST)
    kind = req.get('kind')
    fields = {'kind', 'source', 'destination', 'source_port', 'assumptions'}
    if kind == 'ALB_BACKEND': fields |= {'alb_request', 'target_group', 'binding'}
    elif kind != 'RDS_DIRECT': raise ValueError('Unsupported segment kind')
    if set(req) != fields or not valid_port(req['source_port']): raise ValueError('Invalid segment request')
    flags = req['assumptions']
    if type(flags) is not dict or set(flags) != _FLAGS or any(type(v) is not bool for v in flags.values()):
        raise ValueError('Explicit segment assumptions required')
    for side in ('source', 'destination'):
        ep = req[side]
        if type(ep) is not dict or set(ep) != {'address','subnet','ip'} or not resource_kind(ep['address']) or resource_kind(ep['subnet']) != 'aws_subnet' or _ip(ep['ip']) is None:
            raise ValueError('Invalid segment endpoint')
    if kind == 'ALB_BACKEND':
        if resource_kind(req['target_group']) not in _TARGETS or resource_kind(req['binding']) not in (*ATTACH,'aws_ecs_service'):
            raise ValueError('Invalid backend binding')
        ar = read_request(json.dumps(req['alb_request'], ensure_ascii=True, allow_nan=False).encode())
        if ar['kind'] != 'ALB_RULE': raise ValueError('Expected ALB rule request')
    return req


def _targets(row, path):
    rel = next((r for r in row.get('relationships',[]) if r['path']==path), None)
    return rel['targets'] if rel and rel['evidence']=='HCL_EXACT_DECLARATION_CANDIDATE' else []


def _ref(address): return '${'+address+'.id}'


def _checks(row):
    return {c['check']:c['status'] for c in row.get('configuration_checks',[])}


def evaluate_hcl_service_segment(resources, raw):
    """Evaluate one asserted segment; no ALB selection, ECS placement or RDS DNS assertion.

    The returned segment prediction is conditional on explicit placement and
    completeness. The enclosing connectivity/authorization remain unknown.
    """
    req = read_segment(raw)
    out = {'schema':'cloudpath-iac-service-segment-v1','layer':'HYPOTHETICAL',
           'kind':req['kind'],'status':'UNKNOWN','reason':'SEGMENT_UNRESOLVED',
           'segment_prediction':'UNKNOWN','connectivity_status':'NOT_EVALUATED',
           'authorization_status':'UNKNOWN','runtime_state':'NOT_OBSERVED','inventory_registration':'NOT_PERFORMED',
           'complete':False,'request_steps':[],'response_steps':[], 'first_blocker_step':None,'conditional_blocker_steps':[],
           'source':None,'destination':None,'destination_port':None,
           'placement_basis':'EXPLICIT_HYPOTHESIS_NOT_ASSIGNED','assumptions':dict(req['assumptions'])}
    def stop(reason): return dict(out,reason=reason)
    if not 1<=len(resources)<=300: raise ValueError('Invalid resource count')
    idx = {r.id:r for r in resources}
    if len(idx)!=len(resources) or any(r.provider!='aws' or resource_kind(r.id) not in _NETWORK|_SERVICES or r.id.count('.')!=1 or '[' in r.id or set(r.attributes)&{'count','for_each','dynamic','provider','region','lifecycle','provisioner','connection'} for r in resources):
        return stop('UNSUPPORTED_ROOT_CONTEXT')
    projection=project_hcl_services(resources,request=req.get('alb_request'))
    if projection['work_limit_exceeded']:return stop('SERVICE_PROJECTION_LIMIT')
    rows={r['address']:r for r in projection['resources']}
    src,dst=req['source'],req['destination']
    a,b=src['address'],dst['address']; ak,bk=resource_kind(a),resource_kind(b)
    if a==b or a not in idx or b not in idx:return stop('ENDPOINT_DECLARATION_UNRESOLVED')
    out.update(source=a,destination=b)
    if req['kind']=='ALB_BACKEND':
        ev=projection['request_evaluation']; listener=rows.get(req['alb_request']['address'],{})
        lb=_linked(listener,'load_balancer_arn',rows)
        if ev['status']!='FORWARD_CONFIGURATION_CANDIDATE' or lb.get('address')!=a or ak not in LB:
            return stop('ALB_FORWARDING_NOT_ESTABLISHED')
        tg=rows.get(req['target_group'],{})
        targets=[x for x in ev['path_bindings'] if x['target_group']==req['target_group']]
        matches=[x for t in targets for x in t['bindings'] if x['address']==req['binding'] and ((x['kind']=='INSTANCE_ATTACHMENT_DECLARATION' and bk=='aws_instance' and x['target_address']==b) or (x['kind']=='ECS_SERVICE_DECLARATION' and bk=='aws_ecs_service' and x['address']==b))]
        if len(matches)!=1:return stop('EXPLICIT_TARGET_BINDING_UNRESOLVED')
        port=matches[0]['port']
        vpcs=_targets(tg,'vpc_id')
        if len(vpcs)!=1:return stop('TARGET_GROUP_VPC_UNRESOLVED')
    else:
        if ak not in ('aws_instance','aws_ecs_service') or bk!='aws_db_instance':return stop('RDS_ENDPOINT_PROFILE_UNSUPPORTED')
        if _checks(rows[b]).get('RDS_PRIVATE_IPV4_PROFILE')!='SUPPORTED_CONFIG_CANDIDATE':return stop('RDS_CONFIGURATION_UNCONFIRMED')
        if idx[b].attributes.get('multi_az') is not False or idx[b].attributes.get('replicate_source_db') or idx[b].attributes.get('db_cluster_identifier'):
            return stop('RDS_INSTANCE_PLACEMENT_UNSUPPORTED')
        port=_value(rows[b],'port');vpcs=[]
    if not valid_port(port):return stop('DESTINATION_PORT_UNRESOLVED')
    out['destination_port']=port
    network=[r for r in resources if resource_kind(r.id) in _NETWORK]
    if len(network)+2>300:return stop('OVERLAY_RESOURCE_LIMIT')
    # All native resources remain unchanged. The model-only aliases never leave
    # this function; their names are deterministic and collision-checked.
    model=list(network); owners=[]
    for side,ep in enumerate((src,dst)):
        address,sub,ip=ep['address'],ep['subnet'],_ip(ep['ip']); k=resource_kind(address)
        context=_subnet(idx,sub)
        if not context:return stop('SUBNET_CONTEXT_UNRESOLVED')
        subnet,vpc,cidr=context
        if ip not in cidr or int(ip)-int(cidr.network_address)<4 or ip==cidr.broadcast_address:
            return stop('HYPOTHETICAL_IP_OUTSIDE_USABLE_SUBNET')
        if k=='aws_instance':
            if not _endpoint(idx,address,ip) or _endpoint(idx,address,ip)[1].id!=sub:return stop('INSTANCE_ADDRESS_UNCONFIRMED')
            model_id=address
        else:
            row=rows[address]
            if k in LB:
                if _value(row,'load_balancer_type')!='application' or _value(row,'ip_address_type')!='ipv4' or idx[address].attributes.get('subnet_mapping'):
                    return stop('ALB_PLACEMENT_PROFILE_UNSUPPORTED')
                subs,groups=_targets(row,'subnets'),_targets(row,'security_groups')
            elif k=='aws_ecs_service':
                if _checks(row).get('ECS_AWSVPC_PROFILE')!='SUPPORTED_CONFIG_CANDIDATE':return stop('ECS_CONFIGURATION_UNCONFIRMED')
                blocks=idx[address].attributes.get('network_configuration')
                if not isinstance(blocks,list) or len(blocks)!=1:return stop('ECS_PLACEMENT_PROFILE_UNSUPPORTED')
                subs,groups=_targets(row,'network_configuration.*.subnets'),_targets(row,'network_configuration.*.security_groups')
            elif k=='aws_db_instance':
                sg=_linked(row,'db_subnet_group_name',rows)
                subs,groups=_targets(sg,'subnet_ids'),_targets(row,'vpc_security_group_ids')
            else:return stop('UNSUPPORTED_ENDPOINT_KIND')
            if sub not in subs or not groups or any(resource_kind(g)!='aws_security_group' for g in groups):return stop('SERVICE_PLACEMENT_UNCONFIRMED')
            if any(not _subnet(idx,s) or _subnet(idx,s)[1].id!=vpc.id for s in subs):return stop('SERVICE_SUBNET_VPC_MISMATCH')
            name=f'cp_hypothetical_service_{side}'; model_id='aws_network_interface.'+name
            if model_id in idx:return stop('OVERLAY_ID_COLLISION')
            model.append(InfrastructureResource(model_id,'aws','network','network_interface',name,{'subnet_id':_ref(sub),'private_ip':str(ip),'security_groups':[_ref(g) for g in groups]}))
        owners.append((model_id,sub,str(ip),vpc.id))
    if owners[0][3]!=owners[1][3] or vpcs and owners[0][3]!=vpcs[0]:return stop('DIRECT_VPC_SCOPE_MISMATCH')
    if not _module_direct_eligible(model):return stop('NETWORK_DECLARATION_SCOPE_UNCONFIRMED')
    # No implicit default route or ACL evidence is promoted to a service segment.
    for _,sub,_,vpc in owners:
        table=find_route_table(model,sub)
        acl,err=association(model,idx[sub],idx[vpc])
        if not table or table.startswith('implicit_main:') or err or not acl:return stop('EXPLICIT_NETWORK_POLICY_COVERAGE_REQUIRED')
    flags=req['assumptions']
    scenario=CommunicationScenario(source_subnet=owners[0][1],source_resource=owners[0][0],source_ip=owners[0][2],destination_resource=owners[1][0],destination_ip=owners[1][2],protocol='tcp',source_port=req['source_port'],destination_port=port,complete_config=flags['complete_config'],complete_nacl_config=flags['complete_nacl_config'],assume_direct_private=flags['assume_direct_private'])
    result=analyze_session(model,scenario,complete_routing_config=flags['complete_routing_config'],assume_tracked_response=flags['assume_tracked_response'])
    trace=result['session_trace']
    # Export only statuses/stages and local step IDs, not raw IPs, internal model
    # IDs, evidence details, policies or unrelated resource attributes.
    aliases={owners[0][0]:a,owners[1][0]:b}
    def steps(direction):
        return [{**{k:s[k] for k in ('id','stage','status','evaluation_mode')},
                 'resource':aliases.get(s['resource'],s['resource']) if s['resource'] in aliases or s['resource'] in idx else None}
                for s in trace[direction]['steps']]
    req_steps,ret_steps=steps('request'),steps('response')
    all_steps=trace['request']['steps']+trace['response']['steps']
    return dict(out,status='SEGMENT_EVALUATED',reason='EXPLICIT_HYPOTHETICAL_DIRECT_SEGMENT_ONLY',segment_prediction=result['predicted_connectivity'],request_steps=req_steps,response_steps=ret_steps,first_blocker_step=result['first_blocker_step'],conditional_blocker_steps=[s['id'] for s in all_steps if s['finding_id'] in result['conditional_blockers']])
