"""Explicit hypothetical direct IPv4 service segments, never a live service path.

Uses a direct root or a validated local module project. Service IPs are
assertions. Temporary model-only ENIs let the existing session engine evaluate
the same network policy rules without persisting an overlay.
"""
from collections import Counter
import json

from backend.analyzer.forwarding_analyzer import _endpoint, _ip, _subnet
from backend.analyzer.network_acl_analyzer import association
from backend.analyzer.routing_analyzer import find_route_table
from backend.analyzer.session_analyzer import analyze_session, compact_stop_evidence
from backend.iac.iam_policy_evaluation import _bounded_json, MAX_REQUEST
from backend.iac.iam_projection import FIELDS as IAM_DECLARATIONS
from backend.iac.managed_service_request import read_request
from backend.iac.managed_service_paths import _linked, _value, _TARGETS
from backend.iac.managed_services import hcl_scope_restricted, project_hcl_services, LB, LISTENER, RULE, TG, ATTACH
from backend.iac.resource_address import resource_kind
from backend.iac.upload_snapshot import _module_direct_eligible
from backend.models.diagnostics import CommunicationScenario
from backend.models.infrastructure import InfrastructureResource
from backend.models.service_config import valid_port

_NETWORK = frozenset('aws_vpc aws_subnet aws_instance aws_network_interface aws_security_group aws_security_group_rule aws_vpc_security_group_ingress_rule aws_vpc_security_group_egress_rule aws_network_acl aws_default_network_acl aws_network_acl_rule aws_network_acl_association aws_route_table aws_default_route_table aws_main_route_table_association aws_route_table_association aws_route'.split())
_SERVICES = frozenset((*LB, *LISTENER, *RULE, *TG, *ATTACH, 'aws_ecs_cluster', 'aws_ecs_service', 'aws_ecs_task_definition', 'aws_db_instance', 'aws_db_subnet_group'))
_FLAGS = {'complete_config', 'complete_nacl_config', 'complete_routing_config', 'assume_direct_private', 'assume_tracked_response'}
_ALB_KINDS = {'ALB_BACKEND', 'ALB_BACKENDS'}
_MAX_BACKENDS = 16


def _read_endpoint(ep):
    if (type(ep) is not dict or set(ep) != {'address', 'subnet', 'ip'}
            or not resource_kind(ep['address']) or resource_kind(ep['subnet']) != 'aws_subnet'
            or _ip(ep['ip']) is None):
        raise ValueError('Invalid segment endpoint')


def _read_backend(backend):
    if (type(backend) is not dict or set(backend) != {'target_group', 'binding', 'destination'}
            or resource_kind(backend['target_group']) not in _TARGETS
            or resource_kind(backend['binding']) not in (*ATTACH, 'aws_ecs_service')):
        raise ValueError('Invalid backend binding')
    _read_endpoint(backend['destination'])


def read_segment(raw):
    req = _bounded_json(raw, MAX_REQUEST)
    kind = req.get('kind')
    fields = {'kind', 'source', 'source_port', 'assumptions'}
    if kind == 'ALB_BACKENDS': fields |= {'alb_request', 'backends'}
    elif kind == 'ALB_BACKEND': fields |= {'alb_request', 'target_group', 'binding', 'destination'}
    elif kind == 'RDS_DIRECT': fields.add('destination')
    else: raise ValueError('Unsupported segment kind')
    if set(req) != fields or not valid_port(req['source_port']): raise ValueError('Invalid segment request')
    flags = req['assumptions']
    if type(flags) is not dict or set(flags) != _FLAGS or any(type(v) is not bool for v in flags.values()):
        raise ValueError('Explicit segment assumptions required')
    _read_endpoint(req['source'])
    if kind == 'ALB_BACKEND':
        _read_backend({key: req[key] for key in ('target_group', 'binding', 'destination')})
    elif kind == 'ALB_BACKENDS':
        backends = req['backends']
        if type(backends) is not list or not 1 <= len(backends) <= _MAX_BACKENDS:
            raise ValueError('Invalid number of backend hypotheses')
        keys = set()
        for backend in backends:
            _read_backend(backend)
            endpoint = backend['destination']
            key = (backend['target_group'], backend['binding'], endpoint['address'], endpoint['subnet'], endpoint['ip'])
            if key in keys:
                raise ValueError('Duplicate backend hypothesis')
            keys.add(key)
    else:
        _read_endpoint(req['destination'])
    if kind in _ALB_KINDS:
        ar = read_request(json.dumps(req['alb_request'], ensure_ascii=True, allow_nan=False).encode())
        if ar['kind'] != 'ALB_RULE': raise ValueError('Expected ALB rule request')
    return req


def _targets(row, path):
    rel = next((r for r in row.get('relationships',[]) if r['path']==path), None)
    return rel['targets'] if rel and rel['evidence']=='HCL_EXACT_DECLARATION_CANDIDATE' else []


def _ref(address): return '${'+address+'.id}'


def _checks(row):
    return {c['check']:c['status'] for c in row.get('configuration_checks',[])}


def _alb_bindings(req, rows, projection):
    listener = rows.get(req['alb_request']['address'])
    ev = projection['request_evaluation']
    if not listener or ev['status'] != 'FORWARD_CONFIGURATION_CANDIDATE':
        return None
    lb = _linked(listener, 'load_balancer_arn', rows)
    source = req['source']['address']
    if lb.get('address') != source or resource_kind(source) not in LB:
        return None
    return {row['target_group']: row for row in ev['path_bindings']}


def _evaluate_alb_backends(req, evaluate_one, bindings, shared_failure):
    outcomes = []
    inspected = set()
    for index, backend in enumerate(req['backends']):
        one = {k: req[k] for k in ('source', 'source_port', 'alb_request', 'assumptions')}
        result = evaluate_one({**one, **backend, 'kind': 'ALB_BACKEND'})
        target_group, binding = backend['target_group'], backend['binding']
        outcomes.append({'candidate_index': index, 'target_group': target_group, 'binding': binding,
                         'destination_address': backend['destination']['address'], 'segment': result})
        if result['status'] == 'SEGMENT_EVALUATED':
            inspected.add((target_group, binding))
    counts = Counter(row['segment']['segment_prediction'] for row in outcomes)
    groups = [
        {'target_group': group, 'declared_bindings': len(row['bindings']),
         'inspected_bindings': sum((group, binding['address']) in inspected for binding in row['bindings']),
         'unresolved_binding_count': row['unresolved_binding_count']}
        for group, row in (bindings or {}).items()
    ]
    return {
        'schema': 'cloudpath-iac-service-backends-v1', 'kind': req['kind'], 'layer': 'HYPOTHETICAL',
        'status': 'BACKENDS_EVALUATED' if counts['REACHABLE'] or counts['BLOCKED'] or inspected else 'UNKNOWN',
        'reason': shared_failure or ('ALB_FORWARDING_NOT_ESTABLISHED' if bindings is None
                                     else 'EXPLICIT_BACKEND_HYPOTHESES_ONLY'),
        'source': req['source']['address'] if bindings is not None else None,
        'source_selection': 'EXPLICIT_HYPOTHESIS_NOT_ASSIGNED',
        'backend_selection': 'NOT_OBSERVED', 'target_health': 'NOT_OBSERVED',
        'authorization_status': 'UNKNOWN', 'connectivity_status': 'NOT_EVALUATED',
        'runtime_state': 'NOT_OBSERVED', 'inventory_registration': 'NOT_PERFORMED',
        'complete': False, 'declared_groups': groups, 'backends': outcomes,
        'hypothesis_counts': {state: counts[state] for state in ('REACHABLE', 'BLOCKED', 'UNKNOWN')},
    }


def evaluate_hcl_service_segment(resources, raw, *, closed_local_modules=None):
    """Evaluate asserted service segments against one HCL configuration.

    Each prediction is conditional on explicit placement and coverage. A batch
    summarizes only its supplied hypotheses and preserves uninspected groups.
    A module context decision comes from the local project loader.
    """
    req = read_segment(raw)
    if len(resources) > 300 or not resources and closed_local_modules is None:
        raise ValueError('Invalid resource count')
    idx = {r.id: r for r in resources}
    shared_failure = None
    rows, bindings = {}, None
    module_context = closed_local_modules is True
    allowed = _NETWORK | _SERVICES | IAM_DECLARATIONS.keys() if module_context else _NETWORK | _SERVICES
    if closed_local_modules is False:
        shared_failure = 'LOCAL_MODULE_CONTEXT_UNCONFIRMED'
    elif len(idx) != len(resources) or any(
            r.provider != 'aws' or len(r.id) > 1000 or resource_kind(r.id) not in allowed
            or (not module_context and (r.id.count('.') != 1 or '[' in r.id))
            or hcl_scope_restricted(r.attributes)
            or set(r.attributes) & {'lifecycle', 'provisioner', 'connection'}
            for r in resources):
        shared_failure = 'UNSUPPORTED_MODULE_CONTEXT' if module_context else 'UNSUPPORTED_ROOT_CONTEXT'
    else:
        projection = project_hcl_services(resources, request=req.get('alb_request'),
                                          flattened_module_references=module_context)
        if projection['work_limit_exceeded']:
            shared_failure = 'SERVICE_PROJECTION_LIMIT'
        else:
            rows = {r['address']: r for r in projection['resources']}
            if req['kind'] in _ALB_KINDS:
                bindings = _alb_bindings(req, rows, projection)
    network = [r for r in resources if resource_kind(r.id) in _NETWORK]

    def evaluate_one(one):
        return _evaluate_one(one, idx, rows, network, bindings, shared_failure)

    if req['kind'] == 'ALB_BACKENDS':
        return _evaluate_alb_backends(req, evaluate_one, bindings, shared_failure)
    return evaluate_one(req)


def _evaluate_one(req, idx, rows, network, bindings, shared_failure):
    out = {'schema':'cloudpath-iac-service-segment-v1','layer':'HYPOTHETICAL',
           'kind':req['kind'],'status':'UNKNOWN','reason':'SEGMENT_UNRESOLVED',
           'segment_prediction':'UNKNOWN','connectivity_status':'NOT_EVALUATED',
           'authorization_status':'UNKNOWN','runtime_state':'NOT_OBSERVED','inventory_registration':'NOT_PERFORMED',
           'complete':False,'request_steps':[],'response_steps':[], 'first_blocker_step':None,'conditional_blocker_steps':[],
           'source':None,'destination':None,'destination_port':None,
           'placement_basis':'EXPLICIT_HYPOTHESIS_NOT_ASSIGNED','assumptions':dict(req['assumptions'])}
    def stop(reason): return dict(out,reason=reason)
    if shared_failure:
        return stop(shared_failure)
    src,dst=req['source'],req['destination']
    a,b=src['address'],dst['address']; ak,bk=resource_kind(a),resource_kind(b)
    if a==b or a not in idx or b not in idx:return stop('ENDPOINT_DECLARATION_UNRESOLVED')
    out.update(source=a,destination=b)
    if req['kind']=='ALB_BACKEND':
        if bindings is None:
            return stop('ALB_FORWARDING_NOT_ESTABLISHED')
        tg=rows.get(req['target_group'],{})
        target=bindings.get(req['target_group'],{})
        matches=[x for x in target.get('bindings',[]) if x['address']==req['binding'] and ((x['kind']=='INSTANCE_ATTACHMENT_DECLARATION' and bk=='aws_instance' and x['target_address']==b) or (x['kind']=='ECS_SERVICE_DECLARATION' and bk=='aws_ecs_service' and x['address']==b))]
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
    # Export local aliases, statuses and compact diagnostics for predicted stops.
    aliases={owners[0][0]:a,owners[1][0]:b}
    findings={f['id']:f for f in result['findings']}
    def steps(direction):
        rows=[]
        for step in trace[direction]['steps']:
            row={k:step[k] for k in ('id','stage','status','evaluation_mode')}
            resource=step['resource']
            row['resource']=aliases.get(resource,resource) if resource in aliases or resource in idx else None
            if step['evaluation_mode']=='PREDICTED_PATH' and step['status'] in ('BLOCKED','UNKNOWN'):
                row['stop_evidence']=compact_stop_evidence(step,findings)
            rows.append(row)
        return rows
    req_steps,ret_steps=steps('request'),steps('response')
    all_steps=trace['request']['steps']+trace['response']['steps']
    return dict(out,status='SEGMENT_EVALUATED',reason='EXPLICIT_HYPOTHETICAL_DIRECT_SEGMENT_ONLY',segment_prediction=result['predicted_connectivity'],request_steps=req_steps,response_steps=ret_steps,first_blocker_step=result['first_blocker_step'],conditional_blocker_steps=[s['id'] for s in all_steps if s['finding_id'] in result['conditional_blockers']])
