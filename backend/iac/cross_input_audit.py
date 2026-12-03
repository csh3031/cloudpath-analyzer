"""Offline HCL/Plan declaration comparison, not an effective policy evaluator.

No Terraform/provider execution, network access, or inference from dependency hints.
Only compare known, bounded declarations. Missing or masked fields stay incomparable.
"""
from ipaddress import ip_network
from backend.iac.resource_address import resource_kind, parse_reference
from backend.iac.common_policy import compare_inline, FIELDS, icmp_fields
from backend.iac.standalone_policy_comparison import compare_policy_declarations
from backend.iac.prefix_list_comparison import compare_prefix_lists

HCL = 'TERRAFORM_HCL'
PLAN = 'TERRAFORM_PLAN_JSON'
RULES = {'aws_security_group_rule': None,
         'aws_vpc_security_group_ingress_rule': 'ingress',
         'aws_vpc_security_group_egress_rule': 'egress'}
MAX_RESOURCES = 300
MAX_ATOMS = 512

def _ref(value):
    return parse_reference(value, attribute='id', wrapped_only=True, aws_only=True) if isinstance(value, str) and len(value) <= 1024 else None


def _known(attrs, states, source):
    return source == HCL or all(states.get(k) == 'PLANNED_VALUE' for k in attrs)


def _atoms(row, group, groups, modern=False, prefix_lists=()):
    """Normalize explicit supported peer declarations; not IP-set equivalence."""
    pkey = 'ip_protocol' if modern else 'protocol'
    p = row.get(pkey)
    if type(p) not in (str, int): raise ValueError('protocol')
    p = {'tcp':6, '6':6, 'udp':17, '17':17, '-1':-1, 'icmp':1, '1':1, 'icmpv6':58, '58':58}.get(str(p).lower())
    if p is None: raise ValueError('protocol')
    lo, hi = row.get('from_port'), row.get('to_port')
    if p == -1 and modern and lo is None and hi is None: lo = hi = 0
    if p in (1,58):
        icmp_fields(p,lo,hi)
    elif type(lo) is not int or type(hi) is not int or not 0 <= lo <= hi <= 65535 or (p == -1 and (lo, hi) != (0,0)):
        raise ValueError('ports')
    peers = []
    allowed = {pkey, 'from_port','to_port','description'}
    forms = {'cidr_ipv4':(4,False),'cidr_ipv6':(6,False), 'referenced_security_group_id':('sg',False), 'prefix_list_id':('prefix',False)} if modern else {'cidr_blocks':(4,True),'ipv6_cidr_blocks':(6,True),'security_groups':('sg',True),'source_security_group_id':('sg',False),'prefix_list_ids':('prefix',True)}
    allowed.update(forms)
    if not modern: allowed.add('self')
    if set(row) - allowed: raise ValueError('field')
    for key,(kind,multiple) in forms.items():
        if key not in row: continue
        value = row[key]
        if value is None or value == '' or value == []: continue
        seq = value if multiple else [value]
        if not isinstance(seq,list) or len(seq) > MAX_ATOMS: raise ValueError('peers')
        for v in seq:
            if not isinstance(v,str) or len(v)>1024: raise ValueError('peer')
            if kind in (4,6):
                n=ip_network(v, strict=True)
                if '/' not in v or n.version != kind or (p == 1 and kind != 4) or (p == 58 and kind != 6): raise ValueError('cidr')
                peers.append(('cidr',str(n)))
            elif kind=='sg':
                target=_ref(v)
                if target not in groups: raise ValueError('unresolved group')
                peers.append(('sg',target))
            else:
                # Compare logical reference only, never membership or deployment identity.
                target = _ref(v)
                if target not in prefix_lists: raise ValueError('unresolved prefix list')
                peers.append(('prefix',target))
        if len(peers)>MAX_ATOMS: raise ValueError('limit')
    if 'self' in row:
        if type(row['self']) is not bool: raise ValueError('self')
        if row['self']: peers.append(('sg',group))
    if not peers or (modern and len(peers)!=1): raise ValueError('peer count')
    return {(p,lo,hi,*peer) for peer in peers}


def _sg_projection(resources, states, source):
    groups={r.id:r for r in resources if r.provider=='aws' and resource_kind(r.id)=='aws_security_group'}
    prefix_lists={r.id for r in resources if r.provider=='aws' and resource_kind(r.id)=='aws_ec2_managed_prefix_list'}
    attached={a:[] for a in groups}; unresolved=False
    for r in resources:
        kind=resource_kind(r.id)
        if kind not in RULES: continue
        target=_ref(r.attributes.get('security_group_id'))
        if r.provider!='aws' or target not in groups: unresolved=True; continue
        attached[target].append(r)
    result={}
    for a,g in groups.items():
        attrs=g.attributes; standalone=attached[a]
        inline=any(k in attrs for k in ('ingress','egress'))
        # Never silently deduplicate mixed ownership: provider-managed inline
        # attributes may reflect independent rules, but that needs outside evidence.
        ownership_conflict=inline and bool(standalone)
        for direction in ('ingress','egress'):
            try:
                if unresolved or ownership_conflict or any(k in attrs for k in ('provider','count','for_each','dynamic')): raise ValueError('ownership')
                atoms=set(); seen=False
                if direction in attrs:
                    rows=attrs[direction]
                    if not _known({direction:rows},states.get(a,{}),source) or not isinstance(rows,list) or len(rows)>MAX_ATOMS: raise ValueError('inline')
                    seen=True
                    for row in rows:
                        if not isinstance(row,dict): raise ValueError('rule')
                        atoms.update(_atoms(row,a,groups,prefix_lists=prefix_lists))
                        if len(atoms)>MAX_ATOMS: raise ValueError('limit')
                for r in standalone:
                    values=r.attributes; kind=resource_kind(r.id)
                    if not _known(values,states.get(r.id,{}),source): raise ValueError('masked rule')
                    d=RULES[kind] or values.get('type')
                    if d not in ('ingress','egress'): raise ValueError('direction')
                    if d!=direction: continue
                    seen=True
                    # Only explicit rule and ownership fields are accepted.
                    row={k:v for k,v in values.items() if k not in ('security_group_id','type','tags','tags_all','id')}
                    atoms.update(_atoms(row,a,groups,kind!='aws_security_group_rule',prefix_lists))
                    if len(atoms)>MAX_ATOMS: raise ValueError('limit')
                result[a,direction]=frozenset(atoms) if seen else None
            except (ValueError,TypeError): result[a,direction]=None
    return result


def compare_snapshots(hcl, plan):
    """Accept existing loader triples. Value-free diagnostic output only."""
    left,_,hs=hcl; right,_,ps=plan
    hm,pm=hs['iac_common_model'],ps['iac_common_model']
    if hm['source']!=HCL or pm['source']!=PLAN: raise ValueError('Expected HCL and Plan')
    if max(len(left),len(right))>MAX_RESOURCES: raise ValueError('Resource limit')
    li={r.id:r for r in left}; ri={r.id:r for r in right}
    if len(li)!=len(left) or len(ri)!=len(right): raise ValueError('Duplicate address')
    states={r['resource']:r['attributes'] for r in ps.get('plan_attribute_status',())}
    la,ra=_sg_projection(left,{},HCL),_sg_projection(right,states,PLAN)
    sg=[]
    for a,d in sorted(la.keys()|ra.keys()):
        x,y=la.get((a,d)),ra.get((a,d))
        status='NOT_COMPARABLE' if x is None or y is None else 'SAME_DECLARED_ATOMS' if x==y else 'DIFFERENT_DECLARED_ATOMS'
        sg.append({'address':a,'direction':d,'status':status})
    inline=[]
    kinds=lambda rs:{a:resource_kind(a) for a,r in rs.items() if r.provider=='aws'}
    lk,rk=kinds(li),kinds(ri)
    for a in sorted(li.keys()&ri.keys()):
        if lk.get(a)=='aws_security_group': continue
        for field in FIELDS.get(lk.get(a),()):
            inline.append({'address':a,'field':field,'status':compare_inline(li[a],ri[a],field,left_source=HCL,right_source=PLAN,right_states=states.get(a,{}),left_kinds=lk,right_kinds=rk)})
    def relationships(m):
        return {(r['address'],x['field']):x for r in m['resources'] for x in r['relationships']}
    lrel,rrel=relationships(hm),relationships(pm); rel=[]
    for a,f in sorted(lrel.keys()|rrel.keys()):
        x,y=lrel.get((a,f),{}),rrel.get((a,f),{})
        status='NOT_COMPARABLE'
        if x.get('evidence')=='EXACT_HCL_DECLARATION_LINK' and y.get('evidence')=='RESOLVED_PLAN_ID_LINK':
            status='SAME_TARGETS' if set(x['targets'])==set(y['targets']) else 'DIFFERENT_TARGETS'
        rel.append({'address':a,'field':f,'status':status})
    return {'schema':'cloudpath-cross-input-audit-v1','source_authenticity':'NOT_VERIFIED',
            'connectivity':'NOT_EVALUATED','effective_policy_equivalence':'NOT_EVALUATED',
            'hcl_restricted':hs['analysis_restricted'],'plan_restricted':ps['analysis_restricted'],
            'hcl_projection_incomplete':hm['incomplete'],'plan_projection_incomplete':pm['incomplete'],
            'hcl_only':sorted(li.keys()-ri.keys()),'plan_only':sorted(ri.keys()-li.keys()),
            'relationships':rel,'sg_declarations':sg,'other_inline_declarations':inline,
            'other_policy_declarations':compare_policy_declarations(left,right,states),
            'prefix_list_declarations':compare_prefix_lists(left,right,states)}
