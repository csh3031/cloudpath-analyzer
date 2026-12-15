"""Build directional predicates from a bound Plan or local HCL declarations."""

from hashlib import sha256
from ipaddress import IPv4Address
import json

from backend.analyzer.network_acl_analyzer import association, collect_rules, dynamic, kind, ref
from backend.analyzer.routing_analyzer import find_route_table
from backend.analyzer.security_group_analyzer import MODERN, members, proto, rules_for
from backend.iac.explicit_plan_policy import EXTRA_TYPES, expanded_policy_profile
from backend.iac.plan_adapter import PREFIX_JOINT_SCOPE
from backend.iac.plan_hypothesis import project_plan_addresses
from backend.iac.plan_validation import TYPES
from backend.iac.prediction_domain import MAX_TERMS, _evaluate_domain, _network
from backend.iac.prediction_joint import evaluate_joint_policy
from backend.iac.prediction_policy import _fields, _integer
from backend.iac.prefix_list_comparison import TYPES as PREFIX_TYPES, project_declared_prefix_lists
from backend.iac.resource_address import parse_reference
from backend.iac.session_projection import DIRECT_PLAN_SCOPES, certified_local_route


SCHEMA = 'cloudpath-conditional-plan-ipv4-joint-policy-v1'
HCL_SCHEMA = 'cloudpath-conditional-hcl-ipv4-joint-policy-v1'
_TERMS = ('source_domain', 'destination_domain')
_PACKET = ('protocol','source_port','destination_port','assume_tracked_response')


def _other_address(domain, excluded):
    for start,end in domain:
        candidate = start + (start == excluded)
        if candidate <= end:
            return candidate
    return None


def _admission_addresses(source, destination):
    ip_src, ip_dst = source[0][0], destination[0][0]
    if ip_src == ip_dst:
        ip_dst = _other_address(destination, ip_src)
        if ip_dst is None:
            ip_dst, ip_src = ip_src, _other_address(source, ip_src)
    return {} if ip_src is None else {'source':str(IPv4Address(ip_src)), 'destination':str(IPv4Address(ip_dst))}


def _packet_rule(rule, cidr):
    protocol = proto(rule.get('ip_protocol', rule.get('protocol')))
    if protocol is None:
        raise ValueError('Unsupported IP protocol')
    _network(cidr)
    ports = None
    if protocol != 'all':
        lo, hi = (_integer(rule.get(key), 0, 65535) for key in ('from_port','to_port'))
        if lo > hi:
            raise ValueError('Reversed policy ports')
        ports = [lo,hi]
    return {'cidr':cidr, 'protocol':protocol.upper(),
            'ports':ports}


def _sg_predicates(rule, form, groups, peer_groups, group, prefixes):
    peer_fields = {'cidr_blocks','security_groups','source_security_group_id','self'}
    common = {'from_port','to_port','description'}
    if form in MODERN:
        peer_fields = {'cidr_ipv4','referenced_security_group_id','prefix_list_id'}
        keys = common | peer_fields | {'security_group_id','ip_protocol','tags','cidr_ipv6'}
        if rule.get('prefix_list_id') in (None, []):
            peer_fields.remove('prefix_list_id')
        if len(set(rule) & peer_fields) != 1:
            raise ValueError('Ambiguous modern peer')
        if rule.get('cidr_ipv6') not in (None, []):
            raise ValueError('Unsupported IPv6')
    else:
        keys = common | peer_fields | {'protocol','ipv6_cidr_blocks','prefix_list_ids'}
        if form == 'aws_security_group_rule':
            keys |= {'security_group_id','type'}
        if rule.get('ipv6_cidr_blocks') not in (None, []):
            raise ValueError('Unsupported IPv6')
    if set(rule) - keys:
        raise ValueError('Unsupported SG fields')
    cidrs = [rule['cidr_ipv4']] if 'cidr_ipv4' in rule else rule.get('cidr_blocks',[])
    referenced = rule.get('security_groups',[])
    prefix = rule.get('prefix_list_id')
    prefix_refs = [prefix] if prefix not in (None, []) else rule.get('prefix_list_ids', [])
    if prefix_refs is None:
        prefix_refs = []
    if not all(isinstance(peers,list) for peers in (cidrs,referenced,prefix_refs)):
        raise ValueError('Invalid SG peer list')
    refs = [ref(v) for v in referenced]
    refs.extend(ref(rule[k]) for k in ('referenced_security_group_id','source_security_group_id') if k in rule)
    if type(rule.get('self',False)) is not bool or not set(refs) <= groups.keys():
        raise ValueError('Unresolved SG peer')
    if rule.get('self'):
        refs.append(group)
    if (not (cidrs or refs or prefix_refs) or
            (form == 'aws_security_group_rule' and sum(map(bool,(cidrs,refs,prefix_refs))) != 1)):
        raise ValueError('Missing or conflicting SG peer')
    # A verified SG reference applies to every candidate of its member.
    normalized = [_packet_rule(rule,cidr) for cidr in cidrs]
    if refs:
        reference = _packet_rule(rule,'0.0.0.0/0')
        if set(refs) & peer_groups:
            normalized.append(reference)
    for value in prefix_refs:
        declaration = prefixes.get(parse_reference(value,attribute='id',wrapped_only=True,aws_only=True))
        if declaration is None or declaration[0] != 'IPv4':
            raise ValueError('Unresolved IPv4 prefix list')
        # Validate protocol and port even when the list is explicitly empty.
        sample = _packet_rule(rule,'0.0.0.0/0')
        normalized.extend(dict(sample,cidr=cidr) for cidr in sorted(declaration[2]))
        if len(normalized) > MAX_TERMS:
            raise ValueError('Prefix list rule limit')
    return normalized


def _sg(resources, index, groups, peer_groups, direction, *, explicit_rules, prefixes):
    if groups is None or peer_groups is None:
        return None
    rules = []
    for gid in sorted(groups[0]):
        rows, uncertain, conflict = rules_for(index[gid], direction, resources)
        if uncertain or conflict:
            return None
        for rid,rule in rows:
            if explicit_rules:
                if not isinstance(rule,dict):
                    return None
                form = kind(index[rid]) if rid in index else 'inline'
                rules.extend(_sg_predicates(rule,form,groups[1],peer_groups[0],gid,prefixes))
                if len(rules)>MAX_TERMS:
                    return None
                continue
            # Inline admission validates CIDR types, protocol and ports. Reject
            # aliases with different precedence in the ordinary SG matcher.
            if (set(rule)-{'protocol','cidr_blocks','from_port','to_port','description',
                           'ipv6_cidr_blocks','security_groups','self','prefix_list_ids'}
                    or any(rule.get(k) not in (None,[]) for k in ('ipv6_cidr_blocks','security_groups','prefix_list_ids'))
                    or ('self' in rule and rule['self'] is not False)):
                return None
            rules.extend(_packet_rule(rule,cidr) for cidr in rule['cidr_blocks'])
    return rules


def _acl(resources, acl, direction, *, explicit_rules):
    rows, invalid = collect_rules(resources, acl, direction)
    keys = {'protocol','cidr_block','ipv6_cidr_block','from_port','to_port',
            'rule_no','action','icmp_type','icmp_code','description'}
    if explicit_rules:
        keys |= {'network_acl_id','rule_number','egress','rule_action'}
    if invalid or any(set(rule)-keys or 'cidr_block' not in rule or rule.get('ipv6_cidr_block')
                      or action not in ('allow','deny') for _,_,action,rule in rows):
        return None
    return [{**_packet_rule(rule,rule['cidr_block']),'number':number,'action':action.upper()}
            for _,number,action,rule in rows]


def _attached_layers(resources, source, destination, *, hcl, explicit_rules, prefixes):
    index = {r.id:r for r in resources}
    vpc = index[source['scope']['vpc']]
    local_network = _network(vpc.attributes['cidr_block'])
    src_subnet, dst_subnet = (index[side['scope']['subnet']] for side in (source,destination))
    s, d = index[source['resource']], index[destination['resource']]
    routes = []
    for subnet in (src_subnet, dst_subnet):
        table = index.get(find_route_table(resources,subnet.id))
        if hcl:
            if src_subnet.id != dst_subnet.id and (
                    table is None or kind(table) != 'aws_route_table'
                    or ref(table.attributes.get('vpc_id')) != vpc.id
                    or table.attributes.get('route',[]) != []
                    or table.attributes.get('propagating_vgws')):
                return None
        elif table is None or not certified_local_route(table,local_network):
            return None
        routes.append([{'cidr':str(local_network),'state':'ACTIVE'}])
    all_groups = {r.id:r for r in resources if kind(r)=='aws_security_group'
                  and ref(r.attributes.get('vpc_id')) == vpc.id and not dynamic(r.attributes)}
    def membership(endpoint):
        ids,unresolved = members(endpoint)
        return (ids,all_groups) if ids and not unresolved and ids <= all_groups.keys() else None
    sg_source, sg_destination = membership(s),membership(d)
    forward_sg = _sg(resources,index,sg_source,sg_destination,'egress',explicit_rules=explicit_rules,prefixes=prefixes)
    destination_sg = _sg(resources,index,sg_destination,sg_source,'ingress',explicit_rules=explicit_rules,prefixes=prefixes)
    if src_subnet.id == dst_subnet.id:
        acl_rule = {'cidr':str(local_network),'protocol':'ALL','ports':None,'number':1,'action':'ALLOW'}
        source_out = source_in = destination_out = destination_in = [acl_rule]
    else:
        source_acl, source_error = association(resources,src_subnet,vpc)
        dest_acl, dest_error = association(resources,dst_subnet,vpc)
        if source_error or dest_error or source_acl is None or dest_acl is None:
            return None
        source_out,source_in,destination_out,destination_in = (
            _acl(resources,acl,direction,explicit_rules=explicit_rules)
            for acl in (source_acl,dest_acl) for direction in ('egress','ingress'))
    request = dict(source_sg_egress=forward_sg, source_nacl_egress=source_out, source_route=routes[0],
                   destination_nacl_ingress=destination_in, destination_sg_ingress=destination_sg)
    response = dict(destination_nacl_egress=destination_out, destination_route=routes[1], source_nacl_ingress=source_in)
    if any(rules is None or len(rules)>MAX_TERMS for rules in (*request.values(),*response.values())):
        return None
    return {name:{kind:{'complete_assertion':True,'rules':rules} for kind,rules in rows.items()}
            for name,rows in (('request_layers',request),('response_layers',response))}


def evaluate_plan_joint_policy(loaded, request, *, plan_raw):
    """Count whole-domain matches; addresses used for admission are never scored."""
    return _evaluate_attached_policy(loaded,request,plan_raw=plan_raw,hcl=False)


def evaluate_hcl_joint_policy(loaded, request):
    """Count candidates using the declared direct-local configuration."""
    return _evaluate_attached_policy(loaded,request,plan_raw=None,hcl=True)


def _hcl_scope(resources, vpc_id):
    index = {r.id:r for r in resources}
    if {r.id for r in resources if kind(r) == 'aws_vpc'} != {vpc_id}:
        return False
    network = _network(index[vpc_id].attributes.get('cidr_block'))
    subnets, route_tables, occupied = {}, set(), set()
    for r in resources:
        a = r.attributes
        if kind(r) == 'aws_subnet':
            cidr = _network(a.get('cidr_block'))
            if ref(a.get('vpc_id')) != vpc_id or not cidr.subnet_of(network) or any(cidr.overlaps(other) for other in subnets.values()):
                return False
            subnets[r.id] = cidr
        elif kind(r) == 'aws_route_table' and ref(a.get('vpc_id')) == vpc_id:
            route_tables.add(r.id)
    for r in resources:
        a = r.attributes
        subnet = ref(a.get('subnet_id'))
        if kind(r) == 'aws_route_table_association' and (subnet not in subnets or ref(a.get('route_table_id')) not in route_tables):
            return False
        if kind(r) == 'aws_instance':
            if subnet not in subnets:
                return False
            if 'private_ip' in a:
                ip = IPv4Address(a['private_ip']) if isinstance(a['private_ip'],str) else None
                if ip is None or ip not in subnets[subnet] or ip in occupied:
                    return False
                occupied.add(ip)
    return True


def _evaluate_attached_policy(loaded, request, *, plan_raw, hcl):
    _fields(request, (*_TERMS,*_PACKET,'approved'))
    if request['approved'] is not True or request['protocol'] not in ('TCP','UDP') or type(request['assume_tracked_response']) is not bool:
        raise ValueError('Explicit IaC policy approval and protocol required')
    _integer(request['source_port'],1,65535)
    _integer(request['destination_port'],1,65535)
    resources,identity,snapshot = loaded
    if hcl:
        if snapshot.get('iac_common_model',{}).get('source') != 'TERRAFORM_HCL':
            raise ValueError('Expected original HCL declarations')
    elif (snapshot.get('input_type') != 'TERRAFORM_PLAN_JSON' or type(plan_raw) is not bytes
          or identity != 'sha256-plan-v2:'+sha256(plan_raw).hexdigest()):
        raise ValueError('Selected Plan evidence does not match the original')
    reports, ranges = {}, {}
    for term in _TERMS:
        operand = term.removesuffix('_domain')
        reports[operand],ranges[operand] = _evaluate_domain(loaded,request[term])
        if request[term]['cidrs'] or request[term]['hypothesis'] is not None:
            raise ValueError('Plan policy expects the whole candidate envelope')
    source, destination = reports.values()
    if source['resource'] == destination['resource']:
        raise ValueError('Select distinct endpoint addresses')
    result = {
        'schema':HCL_SCHEMA if hcl else SCHEMA, 'base_identity':identity,
        'policy_source':'TERRAFORM_HCL_ATTACHED_POLICIES' if hcl else 'TERRAFORM_PLAN_ATTACHED_INLINE_POLICIES',
        'request_sha256':sha256(json.dumps(request,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
        'status':'UNKNOWN','reason':None,'domains':reports,'attachment_status':'NOT_VERIFIED',
        'assume_tracked_response':request['assume_tracked_response'], 'incomplete_layers':[],
        'allocation_status':'NOT_VERIFIED','feasible_predicate':'UNKNOWN','connectivity_status':'NOT_EVALUATED',
        'candidate_pairs':None,'request':None,'conditional_response':None,'round_trip':None,
    }
    if not all(ranges.values()):
        return {**result,'reason':'ENDPOINT_DOMAIN_UNRESOLVED'}
    if source['scope']['vpc'] != destination['scope']['vpc']:
        return {**result,'reason':'JOINT_POLICY_VPC_UNSUPPORTED'}
    failure = 'HCL_POLICY_NOT_CERTIFIED' if hcl else 'PLAN_POLICY_NOT_CERTIFIED'
    explicit_rules = hcl
    states = {}
    if hcl:
        if snapshot.get('analysis_restricted') is not False or any(
                r.provider != 'aws' or kind(r) not in TYPES | EXTRA_TYPES | PREFIX_TYPES or dynamic(r.attributes)
                or any(k in r.attributes for k in ('provider','region','ipv6_cidr_block','ipv6_cidr_blocks',
                                                  'assign_generated_ipv6_cidr_block','ipv6_addresses',
                                                  'secondary_private_ips','secondary_private_ip_address_count',
                                                  'network_interface','primary_network_interface','network_interface_id','private_ips'))
                or (kind(r)=='aws_route_table_association' and r.attributes.get('gateway_id'))
                for r in resources):
            return {**result,'reason':failure}
    else:
        choices = _admission_addresses(ranges['source'],ranges['destination'])
        if not choices:
            return {**result,'reason':'NO_DISTINCT_CANDIDATES','candidate_pairs':0}
        projected = project_plan_addresses(plan_raw,identity,{reports[side]['resource']:ip for side,ip in choices.items()},
                                           joint_prefix_lists=True)
        if projected is None:
            return {**result,'reason':failure}
        resources, effective = projected
        plan_scope = effective['plan_session_scope']
        if plan_scope not in DIRECT_PLAN_SCOPES and plan_scope != PREFIX_JOINT_SCOPE:
            return {**result,'reason':failure}
        # Context and instance-set certificates can include either policy form.
        states = {row['resource']:row['attributes'] for row in effective['plan_attribute_status']}
        explicit_rules = plan_scope == PREFIX_JOINT_SCOPE or expanded_policy_profile(resources)
    try:
        if hcl and not _hcl_scope(resources,source['scope']['vpc']):
            return {**result,'reason':failure}
        prefixes = project_declared_prefix_lists(resources,states,plan=not hcl)
        layers = _attached_layers(resources,source,destination,hcl=hcl,explicit_rules=explicit_rules,prefixes=prefixes)
    except ValueError:
        return {**result,'reason':failure}
    if layers is None:
        return {**result,'reason':failure}
    if explicit_rules and not hcl:
        result['policy_source'] = 'TERRAFORM_PLAN_ATTACHED_EXPLICIT_POLICIES'
    evaluated = evaluate_joint_policy(loaded,{**{name:request[name] for name in (*_TERMS,*_PACKET)},**layers})
    fields = ('status','reason','candidate_pairs','same_address_pairs_excluded','request','conditional_response','round_trip')
    return {**result,**{k:evaluated[k] for k in fields},
            'attachment_status':'HCL_DECLARATION_RELATIONSHIPS' if hcl else 'CERTIFIED_PLAN_RELATIONSHIPS',
            'nacl_boundary':'NOT_APPLICABLE' if source['scope']['subnet']==destination['scope']['subnet'] else 'CROSS_SUBNET'}
