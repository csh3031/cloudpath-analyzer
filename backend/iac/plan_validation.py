"""Conservative semantic eligibility for planned direct IPv4 sessions.

Expression references are hints, never substitutes for planned IDs. This
validator deliberately accepts only a small known-value, single-VPC subset.
"""
from ipaddress import ip_address, ip_network
import re
from backend.iac.resource_address import resource_kind
from backend.analyzer.network_acl_analyzer import ref, association, collect_rules
from backend.analyzer.forwarding_analyzer import _endpoint
from backend.iac.session_projection import certified_local_route
from backend.iac.explicit_plan_policy import EXTRA_TYPES, expanded_policy_profile, validate_explicit_policies
from backend.iac.prefix_list_comparison import TYPES as PREFIX_TYPES

TYPES = {'aws_vpc','aws_subnet','aws_instance','aws_route_table',
         'aws_route_table_association','aws_security_group','aws_network_acl'}


def reference_hints(doc, parsed, ref_fields):
    """Root unindexed declarations only; metadata does not enter graph edges."""
    root = doc.get('configuration', {})
    root = root.get('root_module', {}) if isinstance(root, dict) else {}
    configs = root.get('resources', []) if isinstance(root, dict) else []
    if not isinstance(configs,list): return []
    known = {r['address'] for r, *_ in parsed}
    hints = []
    for c in configs[:300]:
        if not isinstance(c,dict) or not isinstance(c.get('address'),str) or c.get('address') not in known: continue
        address = c['address']
        if '[' in address or address.startswith('module.'): continue
        expr = c.get('expressions')
        if not isinstance(expr,dict): continue
        for field in sorted(ref_fields):
            e=expr.get(field)
            if not isinstance(e,dict): continue
            refs = e.get('references',[])
            if not isinstance(refs,list): continue
            targets = sorted({x[:-3] for x in refs[:300] if isinstance(x,str) and len(x)<=1000 and x.endswith('.id') and x[:-3] in known})
            for target in targets:
                item = {'source':address,'field':field,'target':target,'kind':'EXPRESSION_REFERENCE_HINT'}
                if item not in hints: hints.append(item)
                if len(hints)>=300: return hints
    return hints


def validate_direct_plan(doc, parsed, resources, *, prefixes=None):
    """Return eligibility issues; do not mutate any input on rejection."""
    reasons=set()
    def bad(s): reasons.add(s)
    idx={r.id:r for r in resources}
    kinds={r.id:resource_kind(r.id) for r in resources}
    def lookup(v,kind):
        r=idx.get(ref(v)); return r if r and kinds[r.id]==kind else None
    def network(v):
        try:
            n=ip_network(v,strict=True);return n if isinstance(v,str) and n.version==4 else None
        except (ValueError,TypeError):return None
    def port(n):return type(n) is int and 0<=n<=65535
    expanded=bool(prefixes) or expanded_policy_profile(resources)
    allowed = TYPES | EXTRA_TYPES
    if prefixes is not None:
        allowed |= PREFIX_TYPES
    if any(k not in allowed for k in kinds.values()):bad('Plan session v2 supports only direct EC2, VPC, subnet, inline SG/NACL and explicit route associations')
    if doc.get('complete') is not True:bad('Complete plan required')
    config=doc.get('configuration',{})
    providers=config.get('provider_config',{}) if isinstance(config,dict) else {}
    root=config.get('root_module',{}) if isinstance(config,dict) else {}
    configs=root.get('resources',[]) if isinstance(root,dict) else []
    if not isinstance(configs,list):configs=[]
    cfg={c.get('address'):c for c in configs if isinstance(c,dict) and isinstance(c.get('address'),str)}
    declared_region=None; alias=None
    if not isinstance(providers,dict) or len(providers)!=1:
        bad('One explicit AWS provider configuration required')
        provider_key=None
    else:
        provider_key,p=next(iter(providers.items()))
        if not isinstance(p,dict) or p.get('full_name')!='registry.terraform.io/hashicorp/aws' or p.get('module_address'):
            bad('Provider identity/alias not supported')
        else:
            alias=p.get('alias')
            if 'alias' in p and (type(alias) is not str or not alias):bad('Invalid provider alias declaration')
            expr=p.get('expressions',{})
            if type(expr) is not dict or set(expr)-{'region'}:
                bad('Provider configuration context not modeled')
            elif 'region' in expr:
                region=expr['region']
                if type(region) is not dict or set(region)!={'constant_value'} or type(region['constant_value']) is not str or not re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+',region['constant_value'],re.ASCII):
                    bad('Provider region declaration unresolved')
                else: declared_region=region['constant_value']
    if len(cfg)!=len(configs):bad('Duplicate or invalid configuration addresses')
    from backend.iac.explicit_plan_modules import qualify_local_modules
    modules, module_report, module_reasons = qualify_local_modules(doc, parsed, provider_key, declared_region, allowed)
    reasons.update(module_reasons)
    if modules is None:
        if isinstance(root,dict) and root.get('module_calls'):
            bad('Module provider semantics not certified for session analysis')
        from backend.iac.explicit_repetition import qualify_root_repetition
        instance_cfg, repetition, repetition_reasons = qualify_root_repetition(doc, parsed, cfg, provider_key, allowed)
        reasons.update(repetition_reasons)
        effective_cfg = {**cfg, **instance_cfg} if instance_cfg is not None else cfg
    else:
        instance_cfg, repetition = modules['config'], None
        effective_cfg = instance_cfg
    regions=set()
    changes={r['address']:r['change'] for r in doc['resource_changes'] if r.get('mode')=='managed' and not r.get('deposed')}
    for row,rid,values,unknown,cs,sensitive in parsed:
        c=effective_cfg.get(row['address'],{})
        if row['address']!=rid or (rid.startswith('module.') and modules is None) or not c or c.get('provider_config_key')!=provider_key or (instance_cfg is None and ('[' in rid or c.get('count_expression') or c.get('for_each_expression'))):
            bad('Root unindexed resources with a common provider required')
        if expanded and (c.get('mode')!='managed' or any(k in c and c[k]!=row.get(k) for k in ('type','name'))):
            bad('Explicit policy configuration identity mismatch')
        from backend.iac.plan_adapter import _has_mask, _mask_at, _after_agrees
        guarded = ('region','ipv6_cidr_block','ipv6_cidr_blocks','assign_generated_ipv6_cidr_block',
                   'secondary_private_ips','ipv6_addresses','network_interface','primary_network_interface','network_interface_id')
        if any(_has_mask(_mask_at(m,k)) for m in (unknown,cs,sensitive) for k in guarded):
            bad('Unresolved or sensitive region/address/interface attribute')
        if any(not _after_agrees(values, changes.get(row['address']), k) for k in guarded):
            bad('Contradictory planned region/address/interface evidence')
        if values.get('region') is not None:
            region=values['region']
            if type(region) is not str or not re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+',region,re.ASCII):
                bad('Invalid planned region value')
            else: regions.add(region)
        if row['type']=='aws_route_table' and isinstance(values.get('route'),list):
            for route in values['route']:
                if not isinstance(route,dict) or any(v not in (None,'',[],False) for k,v in route.items() if k not in ('cidr_block','gateway_id')):
                    bad('Unmodeled explicit route fields')
        if values.get('ipv6_cidr_block') or values.get('ipv6_cidr_blocks') or values.get('assign_generated_ipv6_cidr_block'):
            bad('IPv6 configuration outside initial session scope')
        # Computed network interfaces or explicit attachments are not certified.
        if row['type']=='aws_instance' and any(values.get(k) for k in ('network_interface','primary_network_interface','network_interface_id','secondary_private_ips','ipv6_addresses')):
            bad('Additional interface or address configuration not supported')
    if len(regions)>1:bad('Multiple regions not supported')
    if declared_region is not None and regions-{declared_region}:bad('Provider region and planned region disagree')
    vpcs=[r for r in resources if kinds[r.id]=='aws_vpc']
    vpc=vpcs[0] if len(vpcs)==1 else None
    vn=network(vpc.attributes.get('cidr_block')) if vpc else None
    if not vn:bad('Exactly one known IPv4 VPC required')
    subs=[r for r in resources if kinds[r.id]=='aws_subnet']
    nets=[]; ips=set(); local_tables=[]
    for r in resources:
        a=r.attributes;k=kinds[r.id]
        if k in ('aws_subnet','aws_security_group','aws_network_acl','aws_route_table') and (not vpc or lookup(a.get('vpc_id'),'aws_vpc')!=vpc):bad('VPC membership missing or inconsistent')
        if k=='aws_subnet':
            n=network(a.get('cidr_block'))
            if not n or not vn or not n.subnet_of(vn) or any(n.overlaps(o) for o in nets):bad('Subnet CIDR missing, overlapping or outside VPC')
            if n:nets.append(n)
        elif k=='aws_instance':
            try:ip=ip_address(a.get('private_ip')) if isinstance(a.get('private_ip'),str) else None
            except ValueError:ip=None
            if not ip or ip in ips or not _endpoint(idx,r.id,ip):bad('Endpoint private address missing, duplicate or invalid')
            if ip:ips.add(ip)
            gs=a.get('vpc_security_group_ids')
            if not isinstance(gs,list) or not gs or any(not lookup(g,'aws_security_group') for g in gs):bad('Explicit SG membership required')
        elif k=='aws_route_table':
            # A known explicit local route may be deduplicated against the HCL engine's implicit local route.
            if not certified_local_route(r, vn):
                bad('Explicit single IPv4 local route required; other route shapes not certified')
            else:local_tables.append(r)
        elif k=='aws_route_table_association':
            if not lookup(a.get('subnet_id'),'aws_subnet') or not lookup(a.get('route_table_id'),'aws_route_table') or a.get('gateway_id'):bad('Invalid route association')
        elif k in ('aws_security_group','aws_network_acl') and not expanded:
            for direction in ('ingress','egress'):
                rows=a.get(direction)
                if not isinstance(rows,list):bad('Explicit known inbound/outbound policy lists required');continue
                for rule in rows:
                    if not isinstance(rule,dict):bad('Invalid inline rule');continue
                    p=str(rule.get('protocol')).lower()
                    if p not in ('tcp','udp','6','17','-1') or not port(rule.get('from_port')) or not port(rule.get('to_port')) or rule['from_port']>rule['to_port']:
                        bad('Unsupported or incomplete rule protocol/ports')
                    if k=='aws_security_group':
                        # First subset: IPv4 CIDR policies, no SG refs, prefix lists or self rules.
                        cidrs=rule.get('cidr_blocks')
                        if not isinstance(cidrs,list) or not cidrs or any(not network(x) for x in cidrs) or any(rule.get(x) for x in ('ipv6_cidr_blocks','security_groups','self','prefix_list_ids','source_security_group_id','referenced_security_group_id')):
                            bad('Only explicit IPv4 CIDR SG rules certified')
                    else:
                        if not network(rule.get('cidr_block')) or rule.get('ipv6_cidr_block') or rule.get('action') not in ('allow','deny') or type(rule.get('rule_no')) is not int or not 1<=rule['rule_no']<=32766:
                            bad('Invalid or unsupported inline NACL rule')
                if k=='aws_network_acl' and collect_rules(resources,r,direction)[1]:bad('NACL rule conflicts')
    for s in subs:
        linked=[r for r in resources if kinds[r.id]=='aws_route_table_association' and ref(r.attributes.get('subnet_id'))==s.id]
        if len(linked)!=1:bad('Exactly one explicit route association per subnet required')
        if vpc:
            acl,err=association(resources,s,vpc)
            if err or not acl:bad('Exactly one explicit NACL per subnet required')
    if expanded: reasons.update(validate_explicit_policies(resources,parsed,changes,prefixes=prefixes))
    from backend.iac.explicit_plan_context import validate_explicit_context
    context, context_reasons=validate_explicit_context(doc,parsed,resources,effective_cfg,provider_key,declared_region,alias,modules=modules)
    reasons.update(context_reasons)
    if len(ips)<2:bad('At least two explicit IPv4 endpoints required')
    return sorted(reasons),local_tables,context,repetition,module_report
