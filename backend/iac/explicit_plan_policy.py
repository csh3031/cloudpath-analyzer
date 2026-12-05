"""Additional static Plan policy profile, not AWS observation or deployment.

Reuse existing SG/NACL engines only for explicit single-provider, single-VPC
IPv4 evidence. No inferred defaults, mixed ownership, external peers or new
provider/route support. No raw values leave this validator.
"""
from ipaddress import ip_network
from backend.iac.resource_address import resource_kind
from backend.analyzer.network_acl_analyzer import ref, collect_rules
from backend.analyzer.security_group_analyzer import MODERN, rules_for, proto

SG_RULES = set(MODERN) | {'aws_security_group_rule'}
ACL_RULES = {'aws_network_acl_rule'}
EXTRA_TYPES = SG_RULES | ACL_RULES | {'aws_network_acl_association'}


def expanded_policy_profile(resources):
    if any(resource_kind(r.id) in EXTRA_TYPES for r in resources):
        return True
    for r in resources:
        if resource_kind(r.id) != 'aws_security_group': continue
        for direction in ('ingress','egress'):
            rows=r.attributes.get(direction)
            if isinstance(rows,list) and any(isinstance(x,dict) and any(x.get(k) for k in ('security_groups','source_security_group_id','referenced_security_group_id','self')) for x in rows):
                return True
    return False



def complete_network_evidence(row, change):
    """Strict shape gate for new profiles, independent of legacy admission.

    Missing/malformed containers are not absence of unknown/sensitive values.
    Only compare network fields consumed by the adapter; no unrelated raw data
    is copied. Nested masks must correspond to the supplied JSON shape.
    """
    from backend.iac.plan_adapter import KINDS, _mask_at, _mask_valid, _after_agrees, _has_mask
    if type(change) is not dict or type(change.get('after')) is not dict or type(row.get('values')) is not dict:return False
    masks=(row.get('sensitive_values'),change.get('after_unknown'),change.get('after_sensitive'))
    if any(type(m) not in (dict,bool) or not _mask_valid(m) for m in masks):return False
    values=row['values']
    def shaped(mask,value):
        if type(mask) is bool:return True
        if type(mask) is list and type(value) is list:
            return len(mask)==len(value) and all(shaped(m,v) for m,v in zip(mask,value))
        if type(mask) is dict and type(value) is dict:
            return all(k in value and shaped(m,value[k]) for k,m in mask.items())
        return False
    # Context and interface fields are consumed by the direct admission gate
    # even when they do not enter the normalized network resource attributes.
    fields=set(KINDS.get(row.get('type'),('','',''))[2].split()) | {'region','ipv6_cidr_block','ipv6_cidr_blocks','assign_generated_ipv6_cidr_block','secondary_private_ips','ipv6_addresses','network_interface','primary_network_interface','network_interface_id'}
    return all(_after_agrees(values,change,k,row.get('type')) and all(shaped(_mask_at(m,k),values.get(k)) and not _has_mask(_mask_at(m,k)) for m in masks) for k in fields)


def _network(v):
    try: return type(v) is str and ip_network(v,strict=True).version==4 and '/' in v
    except ValueError: return False


def _ports(rule, p, *, allow_absent=False):
    lo,hi=rule.get('from_port'),rule.get('to_port')
    if p=='all': return (type(lo) is int and type(hi) is int and lo==hi==0) or (allow_absent and lo is None and hi is None)
    return type(lo) is int and type(hi) is int and 0<=lo<=hi<=65535


def validate_explicit_policies(resources, parsed, changes, *, prefixes=None):
    """Return fixed reason codes for unsupported/contradictory inputs."""
    from backend.iac.plan_adapter import KINDS, _has_mask, _mask_at, _after_agrees
    idx={r.id:r for r in resources}; groups={r.id:r for r in resources if resource_kind(r.id)=='aws_security_group'}
    acls={r.id:r for r in resources if resource_kind(r.id)=='aws_network_acl'}
    reasons=set()
    def bad(message): reasons.add(message)
    # New profile requires full change-side presence and explicit mask containers.
    # All network fields of the entire input are covered by adapter normalization.
    # Extra rule fields must not disappear on allowlist projection.
    metadata={'id','arn','region','tags','tags_all','description','security_group_rule_id','owner_id'}
    for row,rid,values,unknown,cs,sensitive in parsed:
        kind=row['type']; c=changes.get(row['address'])
        if not complete_network_evidence(row,c):
            bad('Explicit policy profile requires complete change evidence');continue
        if kind in EXTRA_TYPES:
            fields=set(KINDS[kind][2].split())
            for k in set(values)|set(c['after']):
                if k not in fields and k not in metadata and (values.get(k) is not None or c['after'].get(k) is not None):
                    bad('Unmodeled standalone policy attribute')
            extra_masked=any(isinstance(m,dict) and any(k not in fields|metadata and _has_mask(v) for k,v in m.items()) for m in (unknown,cs,sensitive))
            if extra_masked or any(_has_mask(_mask_at(m,k)) for m in (unknown,cs,sensitive) for k in fields):
                bad('Unresolved standalone policy field')
            if any(not _after_agrees(values,c,k,kind) for k in fields):
                bad('Contradictory standalone policy field')
    def sg_rule(rule,group,style):
        if not isinstance(rule,dict):return False
        peers={'cidr_blocks','security_groups','self'} if style=='inline' else {'cidr_blocks','source_security_group_id','self'} if style=='legacy' else {'cidr_ipv4','referenced_security_group_id'}
        proto_key='ip_protocol' if style=='modern' else 'protocol'
        prefix_key = 'prefix_list_id' if style=='modern' else 'prefix_list_ids'
        if prefixes is not None and rule.get(prefix_key) not in (None, []):
            peers.add(prefix_key)
        permitted=peers|{proto_key,'from_port','to_port'}
        if style!='inline':permitted.add('security_group_id')
        if style=='legacy':permitted.add('type')
        # Known empty IPv6/prefix defaults are accepted only as exact empty list
        # or absent optional scalar. Other non-modeled fields are not ignored.
        empty={'ipv6_cidr_blocks','prefix_list_ids'} if style!='modern' else {'cidr_ipv6','prefix_list_id'}
        if any(k not in permitted and not (k in empty and (v is None or v==[])) for k,v in rule.items()):return False
        p=proto(rule.get(proto_key));
        if p is None or not _ports(rule,p,allow_absent=style=='modern'):return False
        found=0
        for k in peers:
            if k not in rule:continue
            v=rule[k]
            if k=='self':
                if type(v) is not bool:return False
                found+=int(v);continue
            seq=v if k in ('cidr_blocks','security_groups','prefix_list_ids') else [v]
            if type(seq) is not list or len(seq)>512:return False
            if k.startswith('cidr'):
                if not all(_network(x) for x in seq):return False
            elif k == prefix_key:
                if not all((p := prefixes.get(ref(x))) is not None and p[0] == 'IPv4' for x in seq):return False
            else:
                if any(ref(x) not in groups or ref(groups[ref(x)].attributes.get('vpc_id'))!=ref(group.attributes.get('vpc_id')) for x in seq):return False
            found+=len(seq)
        # Modern AWS rule has exactly one source/destination. Legacy uses one
        # peer kind (a list of CIDRs is allowed). Inline rules may combine kinds.
        if style=='modern':return found==1
        if style=='legacy' and sum(bool(rule.get(k)) for k in peers)!=1:return False
        return found>0
    def acl_rule(rule,standalone):
        if not isinstance(rule,dict):return False
        allowed={'protocol','from_port','to_port','cidr_block','ipv6_cidr_block','icmp_type','icmp_code'} | ({'network_acl_id','rule_number','egress','rule_action'} if standalone else {'rule_no','action'})
        if set(rule)-allowed:return False
        p=proto(rule.get('protocol'))
        if p is None or not _ports(rule,p) or rule.get('ipv6_cidr_block') or any(rule.get(k) not in (None,0) for k in ('icmp_type','icmp_code')):return False
        n=rule.get('rule_number' if standalone else 'rule_no'); action=rule.get('rule_action' if standalone else 'action')
        return _network(rule.get('cidr_block')) and type(n) is int and 1<=n<=32766 and action in ('allow','deny') and (not standalone or type(rule.get('egress')) is bool)
    for r in resources:
        k=resource_kind(r.id); a=r.attributes
        if k in SG_RULES:
            group=groups.get(ref(a.get('security_group_id')))
            if group is None or (k not in MODERN and a.get('type') not in ('ingress','egress')) or not sg_rule(a,group,'modern' if k in MODERN else 'legacy'):
                bad('Invalid explicit standalone SG rule')
        elif k in ACL_RULES:
            if ref(a.get('network_acl_id')) not in acls or not acl_rule(a,True):bad('Invalid explicit standalone NACL rule')
        elif k=='aws_network_acl_association':
            if ref(a.get('network_acl_id')) not in acls or ref(a.get('subnet_id')) not in idx or resource_kind(ref(a.get('subnet_id')))!='aws_subnet':bad('Invalid explicit NACL association')
    for group in groups.values():
        standalone=[r for r in resources if resource_kind(r.id) in SG_RULES and ref(r.attributes.get('security_group_id'))==group.id]
        for direction in ('ingress','egress'):
            rows=group.attributes.get(direction)
            if (not standalone and type(rows) is not list) or (rows is not None and (type(rows) is not list or not all(sg_rule(x,group,'inline') for x in rows))):bad('Invalid explicit inline SG policy')
            collected,incomplete,conflict=rules_for(group,direction,resources)
            if incomplete or conflict or (standalone and not collected):bad('Mixed, incomplete or absent standalone SG direction')
    for acl in acls.values():
        standalone=[r for r in resources if resource_kind(r.id) in ACL_RULES and ref(r.attributes.get('network_acl_id'))==acl.id]
        for direction in ('ingress','egress'):
            rows=acl.attributes.get(direction)
            if (not standalone and type(rows) is not list) or (rows is not None and (type(rows) is not list or not all(acl_rule(x,False) for x in rows))):bad('Invalid explicit inline NACL policy')
            collected,incomplete=collect_rules(resources,acl,direction)
            if incomplete or (standalone and not collected):bad('Mixed, incomplete or absent standalone NACL direction')
    return reasons
