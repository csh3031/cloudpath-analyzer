"""Compare explicit ACL/route declarations, not AWS policy effects.

Reuse the bounded inline normalizer after lossless field mapping. Unknown
ownership, mixed representations and unknown values are not comparable.
"""
from dataclasses import replace
from backend.iac.common_policy import normalized_inline, MAX_RULES
from backend.iac.resource_address import resource_kind, parse_reference

HCL = 'TERRAFORM_HCL'
PLAN = 'TERRAFORM_PLAN_JSON'
SPECS = {
    'aws_network_acl': ('aws_network_acl_rule', 'network_acl_id', ('ingress', 'egress')),
    'aws_route_table': ('aws_route', 'route_table_id', ('route',)),
}


def _mapped(attrs, kind, owner_field, *, source):
    row = {k:v for k,v in attrs.items() if k != owner_field}
    if kind == 'aws_network_acl':
        # Registry documents false as the standalone HCL default.
        # A missing Plan value is not evidence of that default.
        direction = row.pop('egress', False if source == HCL else None)
        if type(direction) is not bool:
            raise ValueError('unknown direction')
        if any(k in row for k in ('rule_no', 'action')):
            raise ValueError('ambiguous field')
        # Preserve explicit ICMP fields; omitted values are not inferred.
        for key in ('icmp_type', 'icmp_code'):
            if row.get(key) is None:
                row.pop(key, None)
        row['rule_no'] = row.pop('rule_number', None)
        row['action'] = row.pop('rule_action', None)
        # Standalone all-protocol ACL rules ignore ports. Accept only
        # absent HCL operands or explicit bounded integers; never infer
        # missing Plan values, nulls, symbols or masked operands.
        protocol = row.get('protocol')
        if type(protocol) in (str, int) and str(protocol).lower() in ('-1', 'all'):
            for key in ('from_port', 'to_port'):
                if key not in row and source == HCL:
                    continue
                value = row.get(key)
                if type(value) is not int or not 0 <= value <= 65535:
                    raise ValueError('unavailable all-protocol operand')
            row.update(protocol=-1, from_port=0, to_port=0)
        return 'egress' if direction else 'ingress', row
    if 'cidr_block' in row or 'ipv6_cidr_block' in row:
        raise ValueError('ambiguous destination')
    row['cidr_block'] = row.pop('destination_cidr_block', None)
    row['ipv6_cidr_block'] = row.pop('destination_ipv6_cidr_block', None)
    return 'route', row


def _project(resources, states, source):
    kinds = {r.id:resource_kind(r.id) for r in resources if r.provider == 'aws'}
    result = {}
    for kind,(rule_kind,owner_field,fields) in SPECS.items():
        owners = {r.id:r for r in resources if kinds.get(r.id) == kind}
        has_propagation = any(resource_kind(r.id)=='aws_vpn_gateway_route_propagation' for r in resources)
        attached = {a:[] for a in owners}; unresolved = False
        for rule in resources:
            if resource_kind(rule.id) != rule_kind:
                continue
            a = rule.attributes.get(owner_field)
            owner = parse_reference(a, attribute='id', wrapped_only=True, aws_only=True) if isinstance(a,str) and len(a)<=1024 else None
            if rule.provider != 'aws' or owner not in owners:
                unresolved = True
                continue
            attached[owner].append(rule)
        for a,owner in owners.items():
            attrs = owner.attributes; rules = attached[a]
            try:
                if unresolved or len(rules)>MAX_RULES or (rules and any(f in attrs for f in fields)):
                    raise ValueError('ambiguous ownership')
                if any(k in attrs for k in ('provider','count','for_each','dynamic')):
                    raise ValueError('unresolved owner')
                if kind == 'aws_route_table' and has_propagation:
                    raise ValueError('standalone propagation not comparable with static routes')
                if kind == 'aws_route_table' and ('propagating_vgws' in attrs and (attrs['propagating_vgws'] != [] or (source==PLAN and states.get(a,{}).get('propagating_vgws')!='PLANNED_VALUE'))):
                    raise ValueError('propagation not comparable')
                rows={f:[] for f in fields}
                for rule in rules:
                    values=rule.attributes
                    if source==PLAN and any(states.get(rule.id,{}).get(k)!='PLANNED_VALUE' for k in values):
                        raise ValueError('unavailable rule value')
                    field,row=_mapped(values,kind,owner_field,source=source)
                    rows[field].append(row)
                for f in fields:
                    if rules:
                        if not rows[f]:
                            result[a,f]=None; continue
                        projected=replace(owner,attributes={f:rows[f]})
                        status,atoms=normalized_inline(projected,f,source=HCL,kinds=kinds)
                    else:
                        status,atoms=normalized_inline(owner,f,source=source,states=states.get(a,{}),kinds=kinds)
                    result[a,f]=atoms if status=='NORMALIZED_INLINE_SUBSET' else None
            except (ValueError,TypeError):
                for f in fields: result[a,f]=None
    return result


def _propagation(resources, states, source):
    """Compare explicit VGW configuration only, never learned route entries."""
    kinds = {r.id:resource_kind(r.id) for r in resources if r.provider == 'aws'}
    tables = {r.id:r for r in resources if kinds.get(r.id)=='aws_route_table'}
    attached = {a:[] for a in tables}; unresolved = False
    def ref(value, kind):
        addr = parse_reference(value, attribute='id', wrapped_only=True, aws_only=True) if isinstance(value,str) and len(value)<=1024 else None
        if kinds.get(addr)!=kind: raise ValueError('unknown reference')
        return addr
    for r in resources:
        if resource_kind(r.id)!='aws_vpn_gateway_route_propagation': continue
        try:
            if r.provider!='aws': raise ValueError('provider')
            owner=ref(r.attributes.get('route_table_id'),'aws_route_table')
            attached[owner].append(r)
        except ValueError: unresolved=True
    result={}
    for a,t in tables.items():
        attrs=t.attributes; rules=attached[a]
        if 'propagating_vgws' not in attrs and not rules and not unresolved: continue
        try:
            if unresolved or any(k in attrs for k in ('provider','count','for_each','dynamic')) or len(rules)>MAX_RULES: raise ValueError('ownership')
            if 'propagating_vgws' in attrs:
                if rules or (source==PLAN and states.get(a,{}).get('propagating_vgws')!='PLANNED_VALUE'): raise ValueError('mixed or unknown propagation')
                values=attrs['propagating_vgws']
                if not isinstance(values,list) or len(values)>MAX_RULES: raise ValueError('invalid list')
                refs=[ref(v,'aws_vpn_gateway') for v in values]
            else:
                refs=[]
                for r in rules:
                    values=r.attributes
                    if set(values)!={'route_table_id','vpn_gateway_id'} or (source==PLAN and any(states.get(r.id,{}).get(k)!='PLANNED_VALUE' for k in values)): raise ValueError('unavailable rule')
                    refs.append(ref(values['vpn_gateway_id'],'aws_vpn_gateway'))
            if len(refs)!=len(set(refs)): raise ValueError('duplicate propagation')
            result[a,'propagating_vgws']=tuple(sorted(refs))
        except (ValueError,TypeError): result[a,'propagating_vgws']=None
    return result


def compare_policy_declarations(left,right,states):
    """Emit address/field/status only; never export atoms or imply equivalence."""
    la,ra=_project(left,{},HCL),_project(right,states,PLAN)
    la.update(_propagation(left,{},HCL)); ra.update(_propagation(right,states,PLAN))
    rows=[]
    for a,f in sorted(la.keys()|ra.keys()):
        x,y=la.get((a,f)),ra.get((a,f))
        status='NOT_COMPARABLE' if x is None or y is None else 'SAME_NORMALIZED_RULES' if x==y else 'DIFFERENT_NORMALIZED_RULES'
        rows.append({'address':a,'field':f,'status':status})
    return rows
