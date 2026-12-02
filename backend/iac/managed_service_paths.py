"""Planned forwarding/policy preparation, not an observed route or policy decision.

No raw identifiers, conditions, documents, request or workload values leave this
layer. Reuse exact declaration resolution and the observed ELB profile predicates.
"""
from backend.models.service_config import supported_target, valid_port, valid_forward_weight

_KNOWN = {'PLANNED_VALUE','HCL_PRESENT_UNVERIFIED'}
_LISTENERS = ('aws_lb_listener','aws_alb_listener')
_RULES = ('aws_lb_listener_rule','aws_alb_listener_rule')
_TARGETS = ('aws_lb_target_group','aws_alb_target_group')


def _value(row, name):
    return row.get('configuration',{}).get(name,{}).get('value')


def _linked(row, path, index):
    rel = next((x for x in row['relationships'] if x['path']==path),None)
    if not rel or rel['evidence']=='NOT_ESTABLISHED' or len(rel['targets'])!=1:
        return {}
    return index.get(rel['targets'][0],{})


def _forward(row, index, raw, state, resolve, restricted, budget):
    address=row['address']; rule=row['kind'] in _RULES
    field='action' if rule else 'default_action'
    out={'status':'UNKNOWN','reason':'ACTION_UNRESOLVED','targets':[],
         'selection_status':'NOT_EVALUATED','runtime_state':'NOT_OBSERVED'}
    def stop(reason):
        return dict(out,reason=reason)
    if restricted(address) or state(address,field) not in _KNOWN:
        return stop('ACTION_UNRESOLVED')
    listener=_linked(row,'listener_arn',index) if rule else row
    if not listener:return stop('LISTENER_UNRESOLVED')
    lb=_linked(listener,'load_balancer_arn',index)
    if not lb:return stop('LOAD_BALANCER_UNRESOLVED')
    kind,protocol=_value(lb,'load_balancer_type'),_value(listener,'protocol')
    if not valid_port(_value(listener,'port')) or kind is None or protocol is None:
        return stop('LISTENER_PROFILE_UNRESOLVED')
    if rule and kind!='application':return stop('RULE_OUTSIDE_PROFILE')
    # Rule conditions and ordering are not evaluated without a request and complete rule set.
    if rule:
        priority=raw[address].get('priority'); conditions=raw[address].get('condition')
        if state(address,'priority') not in _KNOWN or type(priority) is not int or not 1<=priority<=50000:
            return stop('RULE_PRIORITY_UNRESOLVED')
        if state(address,'condition') not in _KNOWN or not isinstance(conditions,list) or not 1<=len(conditions)<=5 or any(not isinstance(c,dict) or not c for c in conditions):
            return stop('RULE_CONDITIONS_UNRESOLVED')
        out['priority_candidate']=priority
        out['condition_status']='PRESENT_NOT_EVALUATED'
    actions=raw[address].get(field)
    if not isinstance(actions,list) or len(actions)!=1 or not isinstance(actions[0],dict):
        return stop('ACTION_CHAIN_UNSUPPORTED')
    action=actions[0]
    if action.get('type')!='forward':return stop('ACTION_NOT_FORWARD')
    if set(action)-{'type','order','target_group_arn','forward'}:
        return stop('ACTION_FIELDS_UNSUPPORTED')
    if 'order' in action and (type(action['order']) is not int or not 1<=action['order']<=50000):
        return stop('ACTION_ORDER_UNRESOLVED')
    refs=[]
    if 'forward' in action:
        # Explicit weighted targets only. Do not infer omitted weights or stickiness.
        f=action['forward']
        if not isinstance(f,list) or len(f)!=1 or not isinstance(f[0],dict) or set(f[0])-{'target_group','stickiness'}:
            return stop('FORWARD_BLOCK_UNRESOLVED')
        groups=f[0].get('target_group')
        if not isinstance(groups,list) or not 1<=len(groups)<=5:
            return stop('FORWARD_TARGET_COUNT')
        for g in groups:
            if not isinstance(g,dict) or set(g)!={'arn','weight'} or not valid_forward_weight(g['weight']):
                return stop('FORWARD_WEIGHT_OR_REFERENCE_UNRESOLVED')
            refs.append((g['arn'],g['weight']))
        if 'target_group_arn' in action and (len(refs)!=1 or action['target_group_arn']!=refs[0][0]):
            return stop('FORWARD_REFERENCE_CONFLICT')
    elif 'target_group_arn' in action:
        refs=[(action['target_group_arn'],None)]
    else:return stop('FORWARD_REFERENCE_UNRESOLVED')
    targets=[]; seen=set()
    for value,weight in refs:
        budget[0]-=1
        if budget[0]<0:return stop('WORK_LIMIT')
        if not isinstance(value,str) or not 0<len(value)<=1024:return stop('TARGET_REFERENCE_UNRESOLVED')
        target=resolve(address,value,_TARGETS,('arn','id'))
        if not target or target not in index:return stop('TARGET_REFERENCE_UNRESOLVED')
        if target in seen:return stop('DUPLICATE_TARGET_REFERENCE')
        seen.add(target); t=index[target]
        args=(kind,protocol,_value(t,'protocol'),_value(t,'target_type'),_value(t,'port'),_value(t,'ip_address_type'))
        profile='UNKNOWN' if any(v is None for v in args) else ('SUPPORTED_CONFIG_CANDIDATE' if supported_target(*args) else 'OUTSIDE_EVALUATOR_PROFILE')
        targets.append({'address':target,'configured_weight':weight,'profile':profile,
                        'weight_status':'ZERO_WEIGHT' if weight==0 else 'POSITIVE_WEIGHT' if weight is not None else 'DIRECT_UNWEIGHTED'})
    out['targets']=targets
    if all(t['configured_weight']==0 for t in targets):return stop('NO_POSITIVE_FORWARD_WEIGHT')
    if any(t['profile']!='SUPPORTED_CONFIG_CANDIDATE' for t in targets):return stop('TARGET_PROFILE_NOT_ESTABLISHED')
    return dict(out,status='FORWARD_CONFIGURATION_CANDIDATE',reason='RULE_CONDITIONAL' if rule else 'DEFAULT_ACTION_ONLY')


def _document_state(value, source):
    # Lazy imports avoid the Plan/common-model import cycle. Existing bounded
    # policy normalizers are reused, without producing a permission verdict.
    from backend.iac.iam_policy_evaluation import _normalize
    from backend.iac.iam_hcl_policy import _normalize_hcl
    if not isinstance(value,str) or len(value)>65536:return 'UNRESOLVED_OR_UNSUPPORTED_DOCUMENT'
    doc=_normalize_hcl(value) if source=='TERRAFORM_HCL' else _normalize(value)
    if doc is None:return 'UNRESOLVED_OR_UNSUPPORTED_DOCUMENT'
    return 'DOCUMENT_SHAPE_CANDIDATE'


def path_candidates(rows,raw,state,resolve,restricted,source,budget):
    index={r['address']:r for r in rows}
    for row in rows:
        a,k=row['address'],row['kind']
        if k in _LISTENERS+_RULES:
            row['forwarding_candidate']=_forward(row,index,raw,state,resolve,restricted,budget)
        if k in ('aws_s3_bucket_policy','aws_vpc_endpoint'):
            s=state(a,'policy')
            status=s
            if s in _KNOWN:
                status='UNRESOLVED_DECLARATION_CONTEXT' if restricted(a) else _document_state(raw[a].get('policy'),source)
            row['policy_candidate']={'document_status':status,'authorization_status':'NOT_EVALUATED',
                                     'attachment_status':'NOT_EVALUATED','complete':False}
        if k in ('aws_eks_cluster','aws_eks_node_group','aws_eks_fargate_profile'):
            row['workload_candidate']={'status':'UNKNOWN','reason':'KUBERNETES_WORKLOAD_EVIDENCE_REQUIRED',
                                      'connectivity_status':'NOT_EVALUATED'}
