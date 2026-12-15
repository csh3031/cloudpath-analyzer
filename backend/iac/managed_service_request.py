"""Explicit offline request against selected planned service declarations.

Only document/forwarding candidates, not effective authorization or a network
session. Raw request, policy, conditions and native identifiers stay local.
"""
import json
import re
from backend.aws.alb_rule_evidence import HOST, PATH, _condition
from backend.aws.s3_authorization_evidence import ASSERTIONS, BUCKET, analyze_s3_authorization
from backend.iac.managed_service_config import ecs_mapping_status
from backend.iac.managed_service_paths import _linked, _value, _LISTENERS, _RULES
from backend.iac.resource_address import resource_kind
from backend.models.service_config import valid_port

_REGIONAL_S3 = re.compile(r'com\.amazonaws\.[a-z]{2}(?:-[a-z0-9]+)+-[1-9][0-9]*\.s3', re.ASCII)
_S3_CONTEXT_FIELDS = {('aws_s3_bucket', 'bucket'): BUCKET, ('aws_s3_bucket_policy', 'bucket'): BUCKET,
                      ('aws_vpc_endpoint', 'service_name'): _REGIONAL_S3}
_REQUEST_FIELDS = {
    'S3_POLICY': {'kind', 'address', 'request'},
    'S3_POLICY_PAIR': {'kind', 'address', 'bucket_policy', 'request'},
    'ALB_RULE': {'kind', 'address', 'host', 'path', 'complete_rules'},
}


def read_request(raw):
    from backend.iac.iam_policy_evaluation import _bounded_json, MAX_REQUEST
    req = _bounded_json(raw, MAX_REQUEST)
    kind = req.get('kind')
    fields = _REQUEST_FIELDS.get(kind) if isinstance(kind, str) else None
    if not fields or set(req) != fields or not isinstance(req['address'],str) or not 1 <= len(req['address']) <= 1000:
        raise ValueError('Invalid managed service request')
    if kind == 'ALB_RULE':
        host,path=req['host'],req['path']
        if (not isinstance(host,str) or not HOST.fullmatch(host) or any(not s or s.startswith('-') or s.endswith('-') or len(s)>63 for s in host.split('.'))
                or not isinstance(path,str) or not PATH.fullmatch(path) or '//' in path or any(s in ('.','..') for s in path.split('/')) or type(req['complete_rules']) is not bool):
            raise ValueError('Unsupported ALB request profile')
    else:
        _policy(req['request'],None,None)
        if kind == 'S3_POLICY_PAIR' and (
                resource_kind(req['address']) != 'aws_vpc_endpoint'
                or not isinstance(req['bucket_policy'], str) or len(req['bucket_policy']) > 1000
                or resource_kind(req['bucket_policy']) != 'aws_s3_bucket_policy'):
            raise ValueError('Invalid S3 policy pair addresses')
    return req


def _policy(request, layer, doc):
    return _selected_policies(request, {layer: doc} if layer is not None and doc is not None else {})


def _selected_policies(request, documents):
    # Completeness describes the selected documents only.
    policies = {k: [documents[k]] if k in documents else [] for k in ('identity', 'bucket', 'endpoint')}
    evidence={'schema':'cloudpath-s3-authz-v1','request':request,'policies':policies,
              'complete':{k:k in documents for k in policies},'assertions':{k:False for k in ASSERTIONS}}
    return analyze_s3_authorization(json.dumps(evidence,ensure_ascii=True,allow_nan=False).encode())


def _normalize_policy(value, source):
    from backend.iac.iam_policy_evaluation import _normalize
    from backend.iac.iam_hcl_policy import _normalize_hcl
    return (_normalize_hcl if source == 'TERRAFORM_HCL' else _normalize)(value)


def allowed_s3_context_literal(kind, field, value):
    pattern = _S3_CONTEXT_FIELDS.get((kind, field))
    return pattern is not None and isinstance(value, str) and len(value) <= 128 and bool(pattern.fullmatch(value))


def _relation_target(row, path):
    relation = next((rel for rel in row['relationships'] if rel['path'] == path), None)
    if relation and relation['evidence'] != 'NOT_ESTABLISHED' and len(relation['targets']) == 1:
        return relation['targets'][0]
    return None


def _s3_pair(req, out, index, raw, state, restricted, source, known):
    request = req['request']
    endpoint = index.get(req['address'])
    bucket_policy = index.get(req['bucket_policy'])
    out.update(bucket_policy=bucket_policy['address'] if bucket_policy else None,
               pair_context='UNCONFIRMED', document_pair_status='UNKNOWN', layers={})
    bucket = _relation_target(bucket_policy, 'bucket') if bucket_policy and not restricted(req['bucket_policy']) else None
    vpc = _relation_target(endpoint, 'vpc_id') if endpoint and not restricted(req['address']) else None
    bucket_name = request['resource'].removeprefix('arn:aws:s3:::').split('/', 1)[0]
    bucket_reason = 'BUCKET_ATTACHMENT_UNCONFIRMED'
    if bucket is not None and state(bucket, 'bucket') == known:
        if raw[bucket]['bucket'] != bucket_name:
            bucket_reason = 'BUCKET_REQUEST_SCOPE_MISMATCH'
        elif any(row['kind'] == 'aws_s3_bucket' and addr != bucket and state(addr, 'bucket') == known
                 and raw[addr]['bucket'] == bucket_name for addr, row in index.items()):
            bucket_reason = 'DUPLICATE_BUCKET_DECLARATION'
        elif any(row['kind'] == 'aws_s3_bucket_policy' and addr != req['bucket_policy']
                 and (_relation_target(row, 'bucket') == bucket or
                      (state(addr, 'bucket') == known and raw[addr]['bucket'] == bucket_name))
                 for addr, row in index.items()):
            bucket_reason = 'DUPLICATE_BUCKET_POLICY_ATTACHMENT'
        else:
            bucket_reason = None
    endpoint_reason = 'S3_ENDPOINT_DECLARATION_UNCONFIRMED'
    endpoint_address = req['address']
    if vpc is not None and state(endpoint_address, 'service_name') == known:
        service = raw[endpoint_address]['service_name']
        endpoint_type = _value(endpoint, 'vpc_endpoint_type')
        if not isinstance(service, str) or not _REGIONAL_S3.fullmatch(service):
            endpoint_reason = 'ENDPOINT_SERVICE_NOT_REGIONAL_S3'
        elif endpoint_type != request['endpoint_type']:
            endpoint_reason = 'ENDPOINT_REQUEST_TYPE_UNCONFIRMED' if endpoint_type is None else 'ENDPOINT_REQUEST_SCOPE_MISMATCH'
        elif source == 'TERRAFORM_HCL':
            endpoint_reason = None
        elif state(endpoint_address, 'id') == known and state(endpoint_address, 'vpc_id') == known:
            endpoint_reason = (None if (raw[endpoint_address]['id'], raw[endpoint_address]['vpc_id']) ==
                               (request['endpoint_id'], request['vpc_id']) else 'ENDPOINT_REQUEST_SCOPE_MISMATCH')
            if endpoint_reason is None and any(
                    row['kind'] == 'aws_vpc_endpoint' and other != endpoint_address
                    and state(other, 'id') == known and raw[other]['id'] == request['endpoint_id']
                    for other, row in index.items()):
                endpoint_reason = 'DUPLICATE_PLAN_ENDPOINT_ID'
    contexts = {'bucket': (req['bucket_policy'], bucket_reason), 'endpoint': (endpoint_address, endpoint_reason)}
    if not bucket_reason and not endpoint_reason:
        out['pair_context'] = ('MATCHED_HCL_DECLARATIONS_ASSERTED_IDS' if source == 'TERRAFORM_HCL'
                               else 'MATCHED_PLAN_CONTEXT')
    documents = {}
    for layer, (address, reason) in contexts.items():
        evidence = {'status': 'UNKNOWN', 'reason': reason, 'matching_allow_count': 0,
                    'matching_deny_count': 0, 'unresolved_statement_count': 0}
        out['layers'][layer] = evidence
        if reason:
            continue
        if state(address, 'policy') != known:
            evidence['reason'] = 'POLICY_VALUE_UNRESOLVED'
            continue
        document = _normalize_policy(raw[address]['policy'], source)
        if document is None:
            evidence['reason'] = 'POLICY_DOCUMENT_UNSUPPORTED'
            continue
        documents[layer] = document
    evaluated = _selected_policies(request, documents)
    if not evaluated['layers']:
        for layer in documents:
            out['layers'][layer]['reason'] = 'REQUEST_SCOPE_UNSUPPORTED'
        return dict(out, reason='REQUEST_SCOPE_UNSUPPORTED')
    for layer in documents:
        evidence = evaluated['layers'][layer]
        out['layers'][layer].update(
            status=evidence['status'], reason='ATTACHED_DOCUMENT_ONLY',
            matching_allow_count=len(evidence['matching_allows']),
            matching_deny_count=len(evidence['matching_denies']),
            unresolved_statement_count=len(evidence['unresolved_statements']))
    if out['pair_context'] == 'UNCONFIRMED':
        return dict(out, reason='S3_POLICY_PAIR_CONTEXT_UNCONFIRMED')
    statuses = {evidence['status'] for evidence in out['layers'].values()}
    if 'EXPLICIT_DENY' in statuses:
        out['document_pair_status'] = 'EXPLICIT_DENY'
    elif statuses == {'ALLOW_CANDIDATE'}:
        out['document_pair_status'] = 'BOTH_DOCUMENTS_ALLOW_CANDIDATE'
    elif 'UNKNOWN' not in statuses and 'NO_MATCHING_ALLOW' in statuses:
        out['document_pair_status'] = 'NO_SHARED_ALLOW_CANDIDATE'
    return dict(out, status='DOCUMENT_PAIR_EVALUATED' if documents else 'UNKNOWN',
                reason='ATTACHED_DOCUMENT_PAIR_ONLY' if documents else 'S3_POLICY_PAIR_DOCUMENTS_UNCONFIRMED')


def _condition_states(conditions,host,path):
    if not isinstance(conditions,list) or not 1<=len(conditions)<=5:return ['UNKNOWN']
    states=[];seen=set()
    mapping={'host_header':('host-header','HostHeaderConfig'),'path_pattern':('path-pattern','PathPatternConfig')}
    for c in conditions:
        if not isinstance(c,dict) or len(c)!=1:return ['UNKNOWN']
        name,block=next(iter(c.items()))
        if name in seen:return ['UNKNOWN']
        seen.add(name)
        if name not in mapping or not isinstance(block,list) or len(block)!=1 or not isinstance(block[0],dict) or set(block[0])!={'values'}:
            states.append('UNKNOWN');continue
        field,key=mapping[name]
        states.append(_condition({'Field':field,key:{'Values':block[0]['values']}},host,path))
    return states


def _ecs_binding_port(row, target, relation, index, raw, state, resolve, known):
    address = row['address']
    task = _linked(row, 'task_definition', index)
    checks = {check['check']: check['status'] for check in row['configuration_checks']}
    if (not task or checks.get('ECS_AWSVPC_PROFILE') != 'SUPPORTED_CONFIG_CANDIDATE'
            or state(address, 'load_balancer') != known or state(task['address'], 'container_definitions') != known):
        return None
    blocks = raw[address].get('load_balancer')
    if not isinstance(blocks, list) or not 1 <= len(blocks) <= 5:
        return None
    by_group = {}
    for block in blocks:
        value = block.get('target_group_arn') if isinstance(block, dict) else None
        if not isinstance(value, str):
            return None
        group = resolve(address, value, ('aws_lb_target_group', 'aws_alb_target_group'), ('arn', 'id'))
        if not group or group in by_group:
            return None
        by_group[group] = block
    if by_group.keys() != set(relation['targets']) or target not in by_group:
        return None
    binding = by_group[target]
    port = binding.get('container_port')
    if (valid_port(port) and ecs_mapping_status({'load_balancer': [binding]}, raw[task['address']], port)
            == 'SUPPORTED_CONFIG_CANDIDATE'):
        return task['address'], port
    return None


def _bindings(targets, rows, index, raw, state, restricted, resolve, known):
    """Connect only explicit target declarations; never assume target membership,
    assigned IP, target health or complete inventory. Keep unsupported branches open.
    """
    result=[]
    for target in targets:
        a=target['address']; tg=index[a]; target_type=_value(tg,'target_type'); candidates=[]; unresolved=0
        for row in rows:
            kind=row['kind']; addr=row['address']
            if kind not in ('aws_lb_target_group_attachment','aws_alb_target_group_attachment','aws_ecs_service'):continue
            field='load_balancer.*.target_group_arn' if kind=='aws_ecs_service' else 'target_group_arn'
            rel=next((x for x in row['relationships'] if x['path']==field),None)
            if not rel or rel['evidence']=='NOT_ESTABLISHED':
                unresolved+=1;continue
            if a not in rel['targets']:continue
            if restricted(addr):unresolved+=1;continue
            if kind=='aws_ecs_service':
                binding = _ecs_binding_port(row, a, rel, index, raw, state, resolve, known)
                if target_type!='ip' or not binding or binding[1]!=_value(tg,'port'):
                    unresolved+=1;continue
                task, port = binding
                candidates.append({'kind':'ECS_SERVICE_DECLARATION','address':addr,'task_definition':task,'port':port})
            else:
                member=next((x for x in row['relationships'] if x['path']=='target_id'),None)
                port=raw[addr].get('port')
                if len(rel['targets'])!=1 or target_type!='instance' or not member or member['evidence']=='NOT_ESTABLISHED' or len(member['targets'])!=1 or resource_kind(member['targets'][0])!='aws_instance' or state(addr,'port')!=known or not valid_port(port):
                    unresolved+=1;continue
                candidates.append({'kind':'INSTANCE_ATTACHMENT_DECLARATION','address':addr,'target_address':member['targets'][0],'port':port})
        result.append({'target_group':a,'bindings':candidates,'unresolved_binding_count':unresolved,
                       'status':'DECLARED_BINDING_CANDIDATES' if candidates else 'UNKNOWN',
                       'membership_status':'NOT_OBSERVED','complete':False})
    return result


def evaluate_request(req,rows,raw,state,restricted,source,resolve,*,context_complete=True):
    index={r['address']:r for r in rows}; a=req['address']; selected=index.get(a)
    out={'schema':'cloudpath-iac-managed-service-request-v1','source':source,'layer':'PLANNED',
         'request_basis':'EXPLICIT_HYPOTHETICAL_ASSERTION','address':a if selected else None,
         'kind':req['kind'],'status':'UNKNOWN','reason':'SELECTED_DECLARATION_UNAVAILABLE',
         'authorization_status':'UNKNOWN','connectivity_status':'NOT_EVALUATED','runtime_state':'NOT_OBSERVED',
         'inventory_registration':'NOT_PERFORMED','complete':False}
    def stop(reason):return dict(out,reason=reason)
    if req['kind'] == 'S3_POLICY_PAIR':
        if not context_complete:
            return dict(out, reason='INPUT_CONTEXT_INCOMPLETE', bucket_policy=None, pair_context='UNCONFIRMED',
                        document_pair_status='UNKNOWN', layers={})
        known = 'PLANNED_VALUE' if source == 'TERRAFORM_PLAN_JSON' else 'HCL_PRESENT_UNVERIFIED'
        return _s3_pair(req, out, index, raw, state, restricted, source, known)
    if not context_complete:return stop('INPUT_CONTEXT_INCOMPLETE')
    if not selected or restricted(a):return out
    known='PLANNED_VALUE' if source=='TERRAFORM_PLAN_JSON' else 'HCL_PRESENT_UNVERIFIED'
    if req['kind']=='S3_POLICY':
        layer={'aws_s3_bucket_policy':'bucket','aws_vpc_endpoint':'endpoint'}.get(selected['kind'])
        if not layer:return stop('UNSUPPORTED_POLICY_ADDRESS')
        out.update(document_match_status='UNKNOWN',matching_allow_count=0,matching_deny_count=0,
                   unresolved_statement_count=0,attachment_status='NOT_EVALUATED')
        if layer=='endpoint' and _value(selected,'vpc_endpoint_type') not in (None,req['request']['endpoint_type']):return stop('ASSERTED_ENDPOINT_TYPE_CONFLICT')
        if state(a,'policy')!=known:return stop('POLICY_VALUE_UNRESOLVED')
        doc = _normalize_policy(raw[a].get('policy'), source)
        if doc is None:return stop('POLICY_DOCUMENT_UNSUPPORTED')
        result=_policy(req['request'],layer,doc)
        if layer not in result['layers']:return stop('REQUEST_SCOPE_UNSUPPORTED')
        ev=result['layers'][layer]
        return dict(out,status='DOCUMENT_EVALUATED',reason='SELECTED_DOCUMENT_ONLY',document_match_status=ev['status'],
                    matching_allow_count=len(ev['matching_allows']),matching_deny_count=len(ev['matching_denies']),
                    unresolved_statement_count=len(ev['unresolved_statements']))
    out.update(rule_selection='UNKNOWN',selected_rule=None,evaluated_rules=[],targets=[],path_bindings=[])
    if selected['kind'] not in _LISTENERS:return stop('UNSUPPORTED_LISTENER_ADDRESS')
    if not req['complete_rules']:return stop('RULE_SET_COMPLETENESS_NOT_ASSERTED')
    lb=_linked(selected,'load_balancer_arn',index)
    if not lb or _value(lb,'load_balancer_type')!='application' or _value(selected,'protocol') not in ('HTTP','HTTPS') or _value(selected,'port') is None:
        return stop('ALB_LISTENER_UNCONFIRMED')
    ordered=[]; priorities=set()
    for r in rows:
        if r['kind'] not in _RULES:continue
        addr=r['address']; listener=_linked(r,'listener_arn',index)
        if not listener or restricted(addr):return stop('RULE_LISTENER_UNRESOLVED')
        if listener['address']!=a:continue
        priority=raw[addr].get('priority')
        if state(addr,'priority')!=known or type(priority) is not int or not 1<=priority<=50000 or priority in priorities:
            return stop('RULE_PRIORITY_UNRESOLVED_OR_DUPLICATE')
        priorities.add(priority);ordered.append((priority,addr,r))
    chosen=selected
    for priority,addr,r in sorted(ordered):
        if state(addr,'condition')!=known: states=['UNKNOWN']
        else: states=_condition_states(raw[addr].get('condition'),req['host'],req['path'])
        match='NO_MATCH' if 'NO_MATCH' in states else 'UNKNOWN' if 'UNKNOWN' in states else 'MATCH'
        out['evaluated_rules'].append({'address':addr,'priority':priority,'status':match})
        if match=='UNKNOWN':return stop('EARLIER_RULE_UNRESOLVED')
        if match=='MATCH':chosen=r;break
    out.update(rule_selection='RULE_MATCH_CANDIDATE',selected_rule=chosen['address'])
    # A known transform cannot be ignored. Presence of an unknown/sensitive Plan
    # transform is also unresolved, even if absent from planned values.
    if chosen is not selected:
        ca=chosen['address']
        if any(state(ca,k)!='NOT_PROVIDED' for k in ('transform','transforms')):return stop('RULE_TRANSFORM_UNSUPPORTED')
    ca=chosen['address']; field='default_action' if chosen is selected else 'action'
    actions=raw[ca].get(field)
    if isinstance(actions,list) and any(isinstance(x,dict) and isinstance(x.get('forward'),list) and any(isinstance(f,dict) and 'stickiness' in f for f in x['forward']) for x in actions):
        return stop('FORWARD_STICKINESS_UNSUPPORTED')
    forward=chosen.get('forwarding_candidate',{})
    if forward.get('status')!='FORWARD_CONFIGURATION_CANDIDATE':return stop('SELECTED_FORWARDING_UNRESOLVED')
    targets=[t for t in forward['targets'] if t['weight_status']!='ZERO_WEIGHT']
    return dict(out,status='FORWARD_CONFIGURATION_CANDIDATE',reason='ASSERTED_RULE_SET_ONLY',targets=targets,
                path_bindings=_bindings(targets,rows,index,raw,state,restricted,resolve,known))


def evaluate_hcl_service_request(resources,request_raw):
    from backend.iac.managed_services import project_hcl_services
    req=read_request(request_raw)
    return project_hcl_services(resources,request=req)['request_evaluation']


def evaluate_plan_service_request(plan_raw,request_raw):
    from backend.iac.plan_adapter import load_plan
    from backend.iac.iam_policy_evaluation import MAX_PLAN
    if not isinstance(plan_raw,bytes) or not 0<len(plan_raw)<=MAX_PLAN:raise ValueError('Invalid Plan size')
    req=read_request(request_raw)
    return load_plan(plan_raw,managed_request=req)[2]['iac_common_model']['managed_services']['request_evaluation']
