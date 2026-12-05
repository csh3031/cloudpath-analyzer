"""Read Terraform show -json planned values, never execute Terraform.

V1 intentionally exposes a partial topology when relationships are unresolved.
V2 enables a strictly bounded known-value direct-session subset.
"""
import hashlib
import json
import re
from backend.models.infrastructure import InfrastructureResource
from backend.iac.resource_address import resource_kind, INDEX
from backend.iac.plan_detail import masked_paths, address_constraints
from backend.iac.plan_relationships import relationship_evidence
from backend.iac.iam_projection import FIELDS as IAM_FIELDS
from backend.iac.prefix_list_comparison import TYPES as PREFIX_TYPES, project_declared_prefix_lists

PREFIX_JOINT_SCOPE = 'DIRECT_KNOWN_IPV4_JOINT_PREFIX_LISTS'

# Keep only network fields consumed by current analyzers. Never retain raw plan,
# outputs, variables, user_data, tags, credentials or provider configuration.
KINDS = {
 'aws_ec2_managed_prefix_list': ('unknown','aws_ec2_managed_prefix_list','address_family max_entries entry'),
 'aws_ec2_managed_prefix_list_entry': ('unknown','aws_ec2_managed_prefix_list_entry','prefix_list_id cidr'),
 'aws_vpc': ('network','vpc','cidr_block'),
 'aws_subnet': ('network','subnet','vpc_id cidr_block availability_zone'),
 'aws_instance': ('compute','instance','subnet_id private_ip vpc_security_group_ids network_interface primary_network_interface network_interface_id security_groups'),
 'aws_network_interface': ('network','network_interface','subnet_id private_ip private_ips security_groups'),
 'aws_route_table': ('network','route_table','vpc_id route propagating_vgws'),
 'aws_route_table_association': ('network','route_table_association','subnet_id route_table_id gateway_id'),
 'aws_main_route_table_association': ('network','main_route_table_association','vpc_id route_table_id'),
 'aws_vpn_gateway_route_propagation': ('network','aws_vpn_gateway_route_propagation','route_table_id vpn_gateway_id'),
 'aws_route': ('network','route','route_table_id destination_cidr_block destination_ipv6_cidr_block destination_prefix_list_id gateway_id nat_gateway_id transit_gateway_id vpc_peering_connection_id network_interface_id instance_id egress_only_gateway_id local_gateway_id carrier_gateway_id core_network_arn vpc_endpoint_id'),
 'aws_internet_gateway': ('network','internet_gateway','vpc_id'),
 'aws_nat_gateway': ('network','nat_gateway','subnet_id connectivity_type'),
 'aws_security_group': ('security','security_group','vpc_id ingress egress'),
 'aws_network_acl': ('security','network_acl','vpc_id subnet_ids ingress egress'),
 'aws_network_acl_association': ('security','aws_network_acl_association','subnet_id network_acl_id'),
 'aws_network_acl_rule': ('security','aws_network_acl_rule','network_acl_id rule_number egress protocol rule_action cidr_block ipv6_cidr_block from_port to_port icmp_type icmp_code'),
 'aws_security_group_rule': ('security','aws_security_group_rule','security_group_id type protocol from_port to_port cidr_blocks ipv6_cidr_blocks source_security_group_id self prefix_list_ids'),
 'aws_vpc_security_group_ingress_rule': ('security','aws_vpc_security_group_ingress_rule','security_group_id ip_protocol from_port to_port cidr_ipv4 cidr_ipv6 referenced_security_group_id prefix_list_id'),
 'aws_vpc_security_group_egress_rule': ('security','aws_vpc_security_group_egress_rule','security_group_id ip_protocol from_port to_port cidr_ipv4 cidr_ipv6 referenced_security_group_id prefix_list_id'),
}
RULE_FIELDS = set('protocol ip_protocol from_port to_port cidr_blocks ipv6_cidr_blocks cidr_ipv4 cidr_ipv6 cidr_block ipv6_cidr_block security_groups source_security_group_id referenced_security_group_id self prefix_list_ids prefix_list_id rule_no rule_number action icmp_type icmp_code gateway_id nat_gateway_id transit_gateway_id vpc_peering_connection_id network_interface_id instance_id egress_only_gateway_id local_gateway_id carrier_gateway_id core_network_arn vpc_endpoint_id destination_prefix_list_id'.split())
REF_FIELDS = set('destination_prefix_list_id prefix_list_id prefix_list_ids vpc_id subnet_id subnet_ids route_table_id gateway_id nat_gateway_id vpc_security_group_ids security_groups source_security_group_id referenced_security_group_id security_group_id network_acl_id network_interface_id instance_id transit_gateway_id vpc_peering_connection_id egress_only_gateway_id local_gateway_id carrier_gateway_id core_network_arn vpc_endpoint_id'.split())
UNKNOWN = '__CLOUDPATH_PLAN_UNRESOLVED__'


def _has_mask(mask):
    if mask is True: return True
    if isinstance(mask, dict): return any(_has_mask(v) for v in mask.values())
    if isinstance(mask, list): return any(_has_mask(v) for v in mask)
    return False


def _mask_at(mask, key):
    return True if mask is True else mask.get(key,False) if isinstance(mask,dict) else False


def _object(value):
    if not isinstance(value,dict): raise ValueError('Invalid Terraform plan structure')
    return value


def _array(value):
    if not isinstance(value,list): raise ValueError('Invalid Terraform plan structure')
    return value


def _mask_valid(value):
    return type(value) is bool or isinstance(value,dict) and all(_mask_valid(v) for v in value.values()) or isinstance(value,list) and all(_mask_valid(v) for v in value)


# Only order-insensitive, explicitly modeled collections. Keep multiplicity,
# types, presence and every field, including descriptions. Do not normalize
# arbitrary lists or malformed policy shapes.
_SET_FIELDS = {'aws_instance': {'vpc_security_group_ids'},
               'aws_network_interface': {'security_groups'},
               'aws_network_acl': {'subnet_ids'},
               'aws_security_group_rule': {'cidr_blocks', 'ipv6_cidr_blocks', 'prefix_list_ids'}}
_RULE_SETS = {'aws_security_group': {'ingress', 'egress'},
              'aws_network_acl': {'ingress', 'egress'},
              'aws_route_table': {'route'},
              'aws_ec2_managed_prefix_list': {'entry'}}
_PEER_SETS = {'cidr_blocks','ipv6_cidr_blocks','security_groups','prefix_list_ids'}

def _canonical_after(value, kind, key):
    def dump(v): return json.dumps(v, sort_keys=True, allow_nan=False)
    def strings(v):
        return type(v) is list and len(v)<=512 and all(type(x) is str for x in v)
    if key in _SET_FIELDS.get(kind, ()) and strings(value):
        return ("scalar_set", dump(sorted(value)))
    if key in _RULE_SETS.get(kind, ()) and type(value) is list and len(value)<=512:
        rows=[]
        for row in value:
            if type(row) is not dict or len(row)>64:
                return dump(value)
            allowed={'cidr','description'} if key=='entry' else RULE_FIELDS | {'description'}
            if set(row)-allowed or any(type(x) is dict or (type(x) is list and not (k in _PEER_SETS and strings(x))) for k,x in row.items()):
                return dump(value)
            rows.append(dump({k:sorted(x) if k in _PEER_SETS and strings(x) else x for k,x in row.items()}))
        return ("rule_set", dump(sorted(rows)))
    return dump(value)


def _after_agrees(values, change, key, kind=None):
    """Check explicit change-side evidence; absent legacy metadata is not proof.

    Only unmasked allowlisted fields are passed here. Exact typed JSON equality
    keeps booleans distinct from numbers; explicitly modeled set ordering is
    ignored without changing membership, multiplicity, or field presence.
    A missing/invalid explicit after object is contradictory evidence.
    """
    if change is None or 'after' not in change:
        return True
    after = change['after']
    if type(after) is not dict or (key in values) != (key in after):
        return False
    if key not in values:
        return True
    try:
        return _canonical_after(values[key], kind, key) == _canonical_after(after[key], kind, key)
    except (ValueError, TypeError, RecursionError):
        return False


def _read(raw):
    def no_duplicates(pairs):
        result={}
        for k,v in pairs:
            if k in result: raise ValueError('Duplicate JSON key')
            result[k]=v
        return result
    try:
        return _object(json.loads(raw,object_pairs_hook=no_duplicates,parse_constant=lambda x: (_ for _ in ()).throw(ValueError('Non-finite JSON number'))))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError('Invalid Terraform Plan JSON') from exc


def load_plan(raw, name='plan.json', max_resources=300, *, managed_request=None, _joint_prefix_lists=False):
    """The internal prefix profile serves only the candidate-pair evaluator."""
    doc=_read(raw)
    version=doc.get('format_version')
    if not isinstance(version,str) or not re.fullmatch(r'1\.\d+',version):
        raise ValueError('Only Terraform Plan JSON format 1.x supported')
    if 'planned_values' not in doc or 'resource_changes' not in doc:
        raise ValueError('Expected terraform show -json plan output, not state or arbitrary JSON')
    if doc.get('errored') is True: raise ValueError('Errored Terraform plan')
    reasons=set()
    if doc.get('complete') is not True: reasons.add('Plan completeness not confirmed')
    if doc.get('deferred_changes') or doc.get('action_invocations'): reasons.add('Deferred changes or action invocations not modeled')
    changes={}; change_rows={}
    for row in _array(doc['resource_changes']):
        row=_object(row)
        if row.get('mode')=='data' and not row.get('deposed'):
            reasons.add('Data source change evidence outside certified direct session scope')
        if row.get('mode')!='managed' or row.get('deposed'): continue
        address=row.get('address')
        if not isinstance(address,str) or address in changes: raise ValueError('Duplicate or invalid plan change address')
        c=_object(row.get('change'))
        for k in ('after_unknown','after_sensitive'):
            if k in c and not _mask_valid(c[k]): raise ValueError('Invalid plan mask')
        changes[address]=c; change_rows[address]=row
    rows=[]; seen_modules=set()
    def walk(module, depth=0, parent=""):
        module=_object(module)
        scope=module.get("address", "")
        if depth:
            if not isinstance(scope,str) or not scope or scope in seen_modules or not scope.startswith(parent+"module."):
                raise ValueError("Invalid or duplicate planned module address")
            seen_modules.add(scope)
        elif scope:
            raise ValueError("Unexpected root module address")
        prefix=scope+"." if scope else ""
        if depth>40: raise ValueError('Plan module nesting exceeds limit')
        for row in _array(_object(module).get('resources',[])):
            row=_object(row)
            if row.get('mode')=='data':
                reasons.add('Data source instance evidence outside certified direct session scope')
            if row.get('mode')!='managed': continue
            address=row.get("address"); kind=row.get("type"); name=row.get("name")
            if not all(isinstance(v,str) for v in (address,kind,name)) or not address.startswith(prefix+kind+"."+name):
                raise ValueError("Plan resource address does not match declaration scope")
            rows.append((row,prefix))
            if len(rows)>max_resources: raise ValueError('Resource limit: 300 instances')
        for child in _array(module.get('child_modules',[])): walk(child,depth+1,prefix)
    walk(_object(doc['planned_values']).get('root_module',{}))
    if not rows: raise ValueError('No planned managed resources found')
    ids={}; aws_ids={}; duplicates=set(); inconsistent_ids=set(); parsed=[]
    for row,prefix in rows:
        address,kind,rname=row.get('address'),row.get('type'),row.get('name')
        if not all(isinstance(x,str) and 0<len(x)<=1000 for x in (address,kind,rname)) or not re.fullmatch(r'[A-Za-z_][\w-]*',kind) or not re.fullmatch(r'[A-Za-z_][\w-]*',rname): raise ValueError('Invalid plan resource address')
        if address in ids: raise ValueError('Duplicate planned resource address')
        if row.get('provider_name')!='registry.terraform.io/hashicorp/aws' or not kind.startswith('aws_'):
            reasons.add('Non-AWS or unsupported provider resource omitted');continue
        c=changes.get(address)
        change_row=change_rows.get(address, {})
        conflicting_metadata=any(k in change_row and change_row[k]!=row.get(k) for k in ('type','name','provider_name'))
        if conflicting_metadata:
            reasons.add('Contradictory planned resource metadata')
        if c is None: reasons.add('Missing resource change metadata')
        elif c.get('actions') not in (['no-op'],['create'],['update'],['delete','create'],['create','delete']):
            reasons.add('Unsupported change action')
            if c.get('actions')==['delete']: continue
        # Shared HCL address grammar; unsupported address shapes retain the previous
        # opaque topology identity and cannot enter session analysis.
        suffix=address[len(prefix):]
        simple=bool(re.fullmatch(re.escape(f'{kind}.{rname}')+INDEX,suffix,re.ASCII))
        common=simple and resource_kind(address)==kind
        if not simple and not suffix.startswith(f'{kind}.{rname}['):
            raise ValueError('Plan resource address does not match declared type/name')
        if not common: reasons.add('Plan address outside shared HCL address grammar')
        rid=address if common else f'{kind}.cpplan_{hashlib.sha256(address.encode()).hexdigest()[:24]}' 
        if rid in ids.values(): raise ValueError('Normalized ID collision')
        ids[address]=rid
        values=_object(row.get('values',{})); sensitive=row.get('sensitive_values',{})
        if not _mask_valid(sensitive): raise ValueError('Invalid sensitive mask')
        unknown=True if conflicting_metadata else (c or {}).get('after_unknown',{}); cs=(c or {}).get('after_sensitive',{})
        native_id=values.get('id')
        if isinstance(native_id,str) and native_id and not any(_has_mask(_mask_at(m,'id')) for m in (unknown,cs,sensitive)):
            if native_id in aws_ids or native_id in inconsistent_ids: duplicates.add(native_id)
            if not _after_agrees(values,c,'id'):
                inconsistent_ids.add(native_id)
                # Quarantine both explicitly conflicting identifiers, without exporting them.
                other=c.get('after',{}).get('id') if isinstance(c.get('after'),dict) else None
                if isinstance(other,str) and other: inconsistent_ids.add(other)
                reasons.add('Contradictory planned identity evidence')
            else:
                aws_ids[native_id]=rid
        parsed.append((row,rid,values,unknown,cs,sensitive))
    if not parsed: raise ValueError('No AWS managed resources found')
    for x in duplicates | inconsistent_ids: aws_ids.pop(x,None)
    if duplicates: reasons.add('Ambiguous AWS resource IDs')
    if set(changes)-{r.get('address') for r,_ in rows}:
        for addr in set(changes)-{r.get('address') for r,_ in rows}:
            if changes[addr].get('actions')!=['delete']: reasons.add('Managed change absent from planned values')
    resources=[]; provenance=[]
    def policy_shape_supported(value):
        # Dropping a nonempty unmodeled policy field could turn different
        # declarations into a false match. Descriptions are non-policy metadata.
        if type(value) is not list or len(value)>512:
            return False
        for rule in value:
            if type(rule) is not dict or len(rule)>64:
                return False
            for field, operand in rule.items():
                if field=='description': continue
                if field not in RULE_FIELDS:
                    if operand is not None: return False
                    continue
                if type(operand) is dict or (type(operand) is list and (len(operand)>512 or any(type(v) in (dict,list) for v in operand))):
                    return False
        return True

    # Share typed direct relation semantics with the common model; never turn
    # a matching native ID of the wrong kind into an analyzer graph edge.
    from backend.iac.common_model import LINKS
    typed_refs = {field: {target} for field,(target,_) in LINKS.items()}
    typed_refs.update({field: {'aws_ec2_managed_prefix_list','aws_prefix_list'}
                       for field in ('prefix_list_id','prefix_list_ids','destination_prefix_list_id')})
    from backend.iac.common_policy import ROUTE_TARGET_KINDS
    typed_refs.update(ROUTE_TARGET_KINDS)
    typed_refs.update({'propagating_vgws': {'aws_vpn_gateway'}, 'vpn_gateway_id': {'aws_vpn_gateway'},
                       'network_interface_id': {'aws_network_interface'},
                       'instance_id': {'aws_instance'}, 'nat_gateway_id': {'aws_nat_gateway'}})
    parsed_kinds = {rid: row['type'] for row,rid,*_ in parsed}
    def normalize(value,key):
        if isinstance(value,str):
            if '${' in value or '%{' in value:
                reasons.add('Unresolved or expression-like planned value'); return UNKNOWN
            if key in REF_FIELDS or key in ('propagating_vgws','vpn_gateway_id'):
                if key=='gateway_id' and value=='local':return value
                if value in aws_ids:
                    target = aws_ids[value]
                    if key in typed_refs and parsed_kinds.get(target) not in typed_refs[key]:
                        reasons.add('Planned reference target type mismatch');return UNKNOWN
                    return '${'+target+'.id}'
                reasons.add('Unresolved external or planned AWS ID');return UNKNOWN
            return value
        if isinstance(value,list):return [normalize(v,key) for v in value]
        if isinstance(value,dict):return {k:normalize(v,k) for k,v in value.items() if k in RULE_FIELDS and v is not None and v!=''}
        if value is None or type(value) in (bool,int,float):return value
        raise ValueError('Invalid planned attribute')
    for row,rid,values,unknown,cs,sensitive in parsed:
        kind=row['type']; category,typ,fields=KINDS.get(kind,('unknown',kind,''))
        if kind not in KINDS or kind == 'aws_vpn_gateway_route_propagation' or (
                not _joint_prefix_lists and kind in PREFIX_TYPES):
            reasons.add('Unsupported AWS resource type present')
        attrs={}; states={}
        # Do not export the native AWS ID; record availability only.
        if any(_has_mask(_mask_at(m,'id')) for m in (cs,sensitive)):
            id_status='SENSITIVE'
        elif _has_mask(_mask_at(unknown,'id')):
            id_status='UNKNOWN_AFTER_APPLY'
        elif not _after_agrees(values,changes.get(row['address']),'id'):
            id_status='UNRESOLVED_REFERENCE_OR_VALUE'
            reasons.add('Contradictory planned identity evidence')
        elif isinstance(values.get('id'),str) and values['id'] in duplicates | inconsistent_ids:
            id_status='AMBIGUOUS'
        elif isinstance(values.get('id'),str) and aws_ids.get(values['id'])==rid:
            id_status='PLANNED_VALUE'
        else:
            id_status='NOT_PROVIDED' 
        for key in fields.split():
            if kind in ('aws_ec2_managed_prefix_list','aws_ec2_managed_prefix_list_entry'):
                change = changes.get(row['address'], {})
                if 'after_unknown' not in change or 'after_sensitive' not in change or change.get('actions') not in (['no-op'], ['create'], ['update'], ['delete','create'], ['create','delete']):
                    states[key]='UNRESOLVED_REFERENCE_OR_VALUE'; attrs[key]=UNKNOWN; continue
            if any(_has_mask(_mask_at(m,key)) for m in (cs,sensitive)):
                states[key]='SENSITIVE';reasons.add('Unknown or sensitive network attribute omitted');attrs[key]=UNKNOWN;continue
            if _has_mask(_mask_at(unknown,key)):
                states[key]='UNKNOWN_AFTER_APPLY';reasons.add('Unknown or sensitive network attribute omitted');attrs[key]=UNKNOWN;continue
            if not _after_agrees(values,changes.get(row['address']),key,kind):
                states[key]='UNRESOLVED_REFERENCE_OR_VALUE'; attrs[key]=UNKNOWN
                reasons.add('Contradictory planned network attribute evidence');continue
            states[key]='NOT_PROVIDED' 
            if key in values and values[key] is not None and values[key]!='':
                # Empty optional attachment blocks should not signal configured ENIs.
                if key in ('network_interface','primary_network_interface','security_groups','propagating_vgws') and values[key]==[]:continue
                if kind in ('aws_security_group','aws_network_acl','aws_route_table') and key in ('ingress','egress','route') and not policy_shape_supported(values[key]):
                    states[key]='UNRESOLVED_REFERENCE_OR_VALUE'; attrs[key]=UNKNOWN
                    reasons.add('Unsupported planned policy field or shape'); continue
                if kind=='aws_ec2_managed_prefix_list' and key=='entry':
                    # Keep only CIDR, not description or other free-text attributes.
                    rows=values[key]
                    attrs[key]=[{'cidr':normalize(x.get('cidr'),'cidr')} for x in rows] if isinstance(rows,list) and len(rows)<=512 and all(isinstance(x,dict) and not (set(x)-{'cidr','description'}) for x in rows) else UNKNOWN
                else:
                    attrs[key]=normalize(values[key],key)
                def unresolved(v):
                    if isinstance(v,str):return v==UNKNOWN
                    if isinstance(v,list):return any(unresolved(x) for x in v)
                    if isinstance(v,dict):return any(unresolved(x) for x in v.values())
                    return False
                states[key]='UNRESOLVED_REFERENCE_OR_VALUE' if unresolved(attrs[key]) else 'PLANNED_VALUE'
        detail = masked_paths([(key, tuple(_mask_at(m,key) for m in (unknown,cs,sensitive)))
                               for key in ('id', *fields.split())
                               if any(_has_mask(_mask_at(m,key)) for m in (unknown,cs,sensitive))], RULE_FIELDS)
        provenance.append({'resource':rid,'source':'TERRAFORM_PLAN_JSON','attributes':states,'native_id_status':id_status,
                           'mask_detail':detail})
        # IAM evidence is status-only; never add IAM values to network attrs or
        # change the existing unsupported-resource/session gate.
        if kind in IAM_FIELDS:
            iam_states = {}
            change = changes.get(row['address'])
            for key in IAM_FIELDS[kind]:
                if any(_has_mask(_mask_at(m, key)) for m in (cs, sensitive)):
                    state = 'SENSITIVE'
                elif _has_mask(_mask_at(unknown, key)):
                    state = 'UNKNOWN_AFTER_APPLY'
                elif (change is None or change.get('actions') not in (['no-op'], ['create'], ['update'], ['delete','create'], ['create','delete'])
                      or 'after_unknown' not in change or 'after_sensitive' not in change):
                    state = 'UNRESOLVED_REFERENCE_OR_VALUE'
                elif key not in values or values[key] is None or values[key] == '':
                    state = 'NOT_PROVIDED'
                else:
                    # Presence in Plan, not policy validity or verified identity.
                    state = 'PLANNED_VALUE'
                iam_states[key] = state
            provenance[-1]['iam_field_status'] = iam_states
        if kind=='aws_instance' and any(k in attrs for k in ('network_interface','primary_network_interface','network_interface_id','security_groups')): reasons.add('Explicit network interface attachment not modeled')
        # Preserve the original address as the display name even for opaque fallback.
        resources.append(InfrastructureResource(rid,'aws',category,typ,row['address'],attrs))
    idx={r.id:r for r in resources}
    def deref(value): return value[2:-4] if isinstance(value,str) and value.startswith('${') and value.endswith('.id}') else None
    # Existing VPCs must not silently inherit an assumed default route table/ACL.
    from backend.analyzer.routing_analyzer import find_route_table
    for s in resources:
        if s.resource_type!='subnet':continue
        v=idx.get(deref(s.attributes.get('vpc_id')))
        if not v:reasons.add('Subnet VPC unresolved');continue
        table=find_route_table(resources,s.id)
        if not table or table.startswith('implicit_main:'):reasons.add('Explicit route table coverage required for Plan analysis')
        # Check explicit known ACL membership without assuming default ACL rules.
        attached=any(resource_kind(r.id)=='aws_network_acl' and '${'+s.id+'.id}' in (r.attributes.get('subnet_ids') if isinstance(r.attributes.get('subnet_ids'),list) else []) or resource_kind(r.id)=='aws_network_acl_association' and r.attributes.get('subnet_id')=='${'+s.id+'.id}' for r in resources)
        if not attached:reasons.add('Explicit NACL coverage required for Plan analysis')
    from backend.iac.plan_validation import validate_direct_plan, reference_hints, expanded_policy_profile
    prefixes = None
    if _joint_prefix_lists and any(resource_kind(r.id) in PREFIX_TYPES for r in resources):
        states = {p['resource']:p['attributes'] for p in provenance}
        prefixes = project_declared_prefix_lists(resources,states,plan=True)
        if not prefixes or any(x is None or x[0] != 'IPv4' for x in prefixes.values()):
            reasons.add('Complete declared IPv4 prefix lists required for joint policy')
    validation,local_tables,context,repetition,module_report=validate_direct_plan(doc,parsed,resources,prefixes=prefixes)
    # Remove the generic data-source barrier only for the new explicitly
    # corroborated profile. All other reasons (including malformed input,
    # unsupported types, topology, policy, region) remain authoritative.
    if context and context['status']=='SUPPLIED_STATIC_CONTEXT_MATCH':
        reasons.discard('Data source change evidence outside certified direct session scope')
        reasons.discard('Data source instance evidence outside certified direct session scope')
    reasons.update(validation)
    restricted=bool(reasons)
    evidence=relationship_evidence(doc,parsed,resources,provenance,KINDS,REF_FIELDS)
    hints=reference_hints(doc,parsed,REF_FIELDS)
    supported_hints={(r['resource'],r['field'],t) for r in evidence['rows'] for t in r['candidate_targets']}
    hints=[h for h in hints if (h['source'],h['field'],h['target']) in supported_hints]
    from backend.iac.iam_plan_relationships import project_plan_iam_relationships
    iam_links, iam_incomplete = project_plan_iam_relationships(doc, parsed, provenance,
        masked=lambda mask, key: _has_mask(_mask_at(mask, key)))
    for item in provenance:
        if "iam_field_status" in item:
            item["iam_relationship_detail"] = iam_links.get(item["resource"], [])
            item["iam_relationship_detail_incomplete"] = iam_incomplete
    from backend.iac.common_model import project_common_model
    common_model = project_common_model(resources, source="TERRAFORM_PLAN_JSON", provenance=provenance)
    from backend.iac.managed_services import project_plan_services
    request_context_complete=True
    if managed_request is not None:
        active_changes={r['address']:r for r in doc['resource_changes'] if r.get('mode')=='managed' and not r.get('deposed')}
        parsed_addresses={row['address'] for row,*_ in parsed}
        request_context_complete=(doc.get('complete') is True and not doc.get('deferred_changes') and not doc.get('action_invocations')
            and len(parsed)==len(rows) and all(rid==row['address'] for row,rid,*_ in parsed)
            and all(row['address'] in active_changes and all(k not in active_changes[row['address']] or active_changes[row['address']][k]==row.get(k) for k in ('type','name','provider_name')) for row,*_ in parsed)
            and all(c.get('actions')==['delete'] for a,c in changes.items() if a not in parsed_addresses))
    services = project_plan_services(parsed, changes, masked=lambda mask, key: _has_mask(_mask_at(mask, key)),
        request=managed_request,context_complete=request_context_complete)
    if services['resources'] or managed_request is not None:
        common_model['managed_services'] = services
    identity='sha256-plan-v2:'+hashlib.sha256(raw).hexdigest()
    return resources,identity,{'files':[{'name':name,'bytes':len(raw)}], 'resource_count':len(resources),
        'analysis_restricted':restricted,'warnings':sorted(reasons),'input_type':'TERRAFORM_PLAN_JSON',
        'relationship_source':'RESOLVED_PLANNED_IDS_NOT_HCL_EXPRESSIONS',
        'plan_session_scope': (PREFIX_JOINT_SCOPE if prefixes else
            'DIRECT_KNOWN_IPV4_EXPLICIT_MODULES' if module_report else
            'DIRECT_KNOWN_IPV4_EXPLICIT_REPETITION' if repetition else
            'DIRECT_KNOWN_IPV4_EXPLICIT_CONTEXT' if context else
            'DIRECT_KNOWN_IPV4_EXPLICIT_POLICIES' if expanded_policy_profile(resources) else
            'DIRECT_KNOWN_IPV4_INLINE_POLICIES') if not restricted else 'TOPOLOGY_ONLY',
        **({'plan_context_evidence':context} if context else {}),
        **({'plan_repetition_evidence':repetition} if repetition else {}),
        **({'plan_module_evidence':module_report} if module_report else {}),
        'expression_reference_hints':hints,'plan_attribute_status':provenance,
        'plan_address_constraints':address_constraints(resources,provenance),
        'plan_relationship_evidence':evidence, 'iac_common_model':common_model}
