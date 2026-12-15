"""Bounded managed-service declaration evidence, never deployed inventory.

One typed path contract for HCL and Plan. Statuses, allowlisted configuration
scalars and exact address candidates leave this layer; no native identifiers, raw policy, task definitions,
credentials, inferred runtime state, or connectivity verdicts are exported.
"""
from collections import Counter
import re
from backend.iac.resource_address import MODULE_PREFIX, resource_kind, parse_reference
from backend.iac.managed_service_config import normalize, config_checks
from backend.iac.managed_service_paths import path_candidates

MAX_ROWS = 300
MAX_VALUES = 300
MAX_WORK = 20000
# A relationship is (source path, allowed target kinds, target identity attributes,
# terminal is a list). '*' is a collection of nested blocks, not HCL evaluation.
LB = ('aws_lb', 'aws_alb')
LISTENER = ('aws_lb_listener', 'aws_alb_listener')
TG = ('aws_lb_target_group', 'aws_alb_target_group')
RULE = ('aws_lb_listener_rule', 'aws_alb_listener_rule')
ATTACH = ('aws_lb_target_group_attachment', 'aws_alb_target_group_attachment')

def link(path, kinds, identities=('id',), multiple=False):
    return (path, (kinds,) if isinstance(kinds, str) else kinds, identities, multiple)

CONTRACT = {}

def register(kinds, family, fields, links=()):
    for kind in (kinds,) if isinstance(kinds, str) else kinds:
        CONTRACT[kind] = (family, tuple(fields.split()), tuple(links))

register(LB, 'ELBV2', 'load_balancer_type internal ip_address_type subnets security_groups subnet_mapping', (
    link('subnets','aws_subnet',multiple=True), link('security_groups','aws_security_group',multiple=True),
    link('subnet_mapping.*.subnet_id','aws_subnet')))
register(LISTENER, 'ELBV2', 'port protocol default_action', (
    link('load_balancer_arn',LB,('arn','id')), link('default_action.*.target_group_arn',TG,('arn','id')),
    link('default_action.*.forward.*.target_group.*.arn',TG,('arn','id'))))
register(RULE, 'ELBV2', 'priority action condition', (
    link('listener_arn',LISTENER,('arn','id')), link('action.*.target_group_arn',TG,('arn','id')),
    link('action.*.forward.*.target_group.*.arn',TG,('arn','id'))))
register(TG, 'ELBV2', 'port protocol target_type ip_address_type health_check', (link('vpc_id','aws_vpc'),))
register(ATTACH, 'ELBV2', 'port availability_zone', (link('target_group_arn',TG,('arn','id')),
    link('target_id',('aws_instance','aws_lb','aws_alb'),('id','arn'))))
register('aws_vpc_peering_connection', 'VPC_PEERING', '', (
    link('vpc_id', 'aws_vpc'), link('peer_vpc_id', 'aws_vpc'),
))
register('aws_ecs_cluster','ECS','name configuration')
register('aws_ecs_task_definition','ECS','family network_mode requires_compatibilities container_definitions cpu memory',(
    link('task_role_arn','aws_iam_role',('arn',)),link('execution_role_arn','aws_iam_role',('arn',))))
register('aws_ecs_service','ECS','launch_type desired_count deployment_controller network_configuration load_balancer',(
    link('cluster','aws_ecs_cluster',('arn','id','name')),link('task_definition','aws_ecs_task_definition',('arn','id')),
    link('network_configuration.*.subnets','aws_subnet',multiple=True),link('network_configuration.*.security_groups','aws_security_group',multiple=True),
    link('load_balancer.*.target_group_arn',TG,('arn','id'))))
register('aws_eks_cluster','EKS','version vpc_config kubernetes_network_config',(
    link('role_arn','aws_iam_role',('arn',)),link('vpc_config.*.subnet_ids','aws_subnet',multiple=True),
    link('vpc_config.*.security_group_ids','aws_security_group',multiple=True)))
register('aws_eks_node_group','EKS','capacity_type scaling_config instance_types',(
    link('cluster_name','aws_eks_cluster',('name','id')),link('node_role_arn','aws_iam_role',('arn',)),link('subnet_ids','aws_subnet',multiple=True)))
register('aws_eks_fargate_profile','EKS','selector',(
    link('cluster_name','aws_eks_cluster',('name','id')),link('pod_execution_role_arn','aws_iam_role',('arn',)),link('subnet_ids','aws_subnet',multiple=True)))
register('aws_db_subnet_group','RDS','name', (link('subnet_ids','aws_subnet',multiple=True),))
register('aws_db_instance','RDS','engine port publicly_accessible network_type multi_az',(
    link('db_subnet_group_name','aws_db_subnet_group',('name','id')),link('vpc_security_group_ids','aws_security_group',multiple=True)))
register('aws_rds_cluster','RDS','engine port network_type',(
    link('db_subnet_group_name','aws_db_subnet_group',('name','id')),link('vpc_security_group_ids','aws_security_group',multiple=True)))
register('aws_rds_cluster_instance','RDS','engine publicly_accessible',(
    link('cluster_identifier','aws_rds_cluster',('cluster_identifier','id')),link('db_subnet_group_name','aws_db_subnet_group',('name','id'))))
register('aws_s3_bucket','S3','bucket bucket_prefix')
for kind, fields in [('aws_s3_bucket_policy','policy'),('aws_s3_bucket_public_access_block','block_public_acls block_public_policy ignore_public_acls restrict_public_buckets'),
                     ('aws_s3_bucket_ownership_controls','rule'),('aws_s3_bucket_acl','acl access_control_policy'),
                     ('aws_s3_bucket_server_side_encryption_configuration','rule')]:
    register(kind,'S3',fields,(link('bucket','aws_s3_bucket',('bucket','id')),))
register('aws_vpc_endpoint','VPC_ENDPOINT','vpc_endpoint_type service_name private_dns_enabled policy ip_address_type',(
    link('vpc_id','aws_vpc'),link('subnet_ids','aws_subnet',multiple=True),link('security_group_ids','aws_security_group',multiple=True),
    link('route_table_ids','aws_route_table',multiple=True)))
for kind, field, target in [('aws_vpc_endpoint_subnet_association','subnet_id','aws_subnet'),
                            ('aws_vpc_endpoint_route_table_association','route_table_id','aws_route_table'),
                            ('aws_vpc_endpoint_security_group_association','security_group_id','aws_security_group')]:
    register(kind,'VPC_ENDPOINT','', (link('vpc_endpoint_id','aws_vpc_endpoint'),link(field,target)))

IDENTITY_FIELDS = {}
for _, _, relationships in CONTRACT.values():
    for _, target_kinds, identities, _ in relationships:
        for kind in target_kinds:
            IDENTITY_FIELDS.setdefault(kind, set()).update(identities)

_MODULE_SCOPE = re.compile(MODULE_PREFIX, re.ASCII)


def hcl_relationship_slot(kind, path):
    """Locate the typed contract for a whole field or a single list element."""
    if kind not in CONTRACT or not path:
        return None
    element = type(path[-1]) is int
    attribute = path[:-1] if element else path
    logical = '.'.join('*' if type(part) is int else part for part in attribute)
    for name, kinds, identities, multiple in CONTRACT[kind][2]:
        if name == logical and (multiple or not element):
            return kinds, identities, multiple and not element
    return None


_MISSING = object()
_INVALID = object()


def _values(attrs, path, multiple, budget):
    values = [attrs]
    for part in path.split('.'):
        out = []
        missing = 0
        empty_collections = 0
        for value in values:
            budget[0] -= 1
            if budget[0] < 0:
                return _INVALID
            if part == '*':
                if not isinstance(value,list) or len(value)>MAX_VALUES:
                    return _INVALID
                if not value:
                    empty_collections += 1
                out.extend(value)
            elif isinstance(value,dict):
                if part in value:
                    out.append(value[part])
                else:
                    missing += 1
            else:
                return _INVALID
            if len(out)>MAX_VALUES:
                return _INVALID
        # Never certify only the populated subset of sibling declarations.
        if (missing or empty_collections) and out:
            return _INVALID
        values = out
    if not values:
        return _MISSING
    if multiple:
        if any(not isinstance(v,list) or len(v)>MAX_VALUES for v in values):
            return _INVALID
        # A populated collection beside an empty sibling is not evidence
        # for the complete relationship set. All-empty retains prior behavior.
        if any(values) and not all(values):
            return _INVALID
        if sum(map(len,values))>MAX_VALUES:
            return _INVALID
        values = [v for group in values for v in group]
    budget[0] -= len(values)
    if budget[0]<0 or any(not isinstance(v,str) or not 0<len(v)<=1024 for v in values):
        return _INVALID
    return values


def _projection(rows, source, status, resolve, restricted=lambda a:False, *, request=None, context_complete=True):
    budget = [MAX_WORK]
    result = []
    for address,kind,attrs in sorted(rows,key=lambda r:r[0]):
        family,fields,links=CONTRACT[kind]
        relations=[]
        for path,kinds,identities,multiple in links:
            state=status(address,path.split('.')[0])
            rel={'path':path,'value_status':state,'targets':[],'evidence':'NOT_ESTABLISHED'}
            if state in ('PLANNED_VALUE','HCL_PRESENT_UNVERIFIED'):
                vals=_values(attrs,path,multiple,budget)
                if vals is _INVALID:
                    rel['value_status']='UNRESOLVED_REFERENCE_OR_VALUE'
                elif vals is _MISSING:
                    rel['value_status']='NOT_PROVIDED'
                elif vals:
                    targets=[resolve(address,v,kinds,identities) for v in vals]
                    if all(targets):
                        rel.update(targets=sorted(set(targets)), evidence='PLANNED_TYPED_VALUE_CANDIDATE' if source=='TERRAFORM_PLAN_JSON' else 'HCL_EXACT_DECLARATION_CANDIDATE')
                    else:
                        rel['value_status']='UNRESOLVED_REFERENCE_OR_VALUE'
            relations.append(rel)
        result.append({'address':address,'kind':kind,'family':family,'field_status':{f:status(address,f) for f in fields},'relationships':relations,
                       'configuration':normalize(kind,attrs,lambda f:status(address,f),restricted=restricted(address))})
    raw_by_address={a:attrs for a,_,attrs in rows}
    config_checks(result,raw_by_address,status)
    path_candidates(result,raw_by_address,status,resolve,restricted,source,budget)
    projection = {'schema':'cloudpath-iac-managed-services-v1','source':source,'layer':'PLANNED','resources':result,
            'complete':False,'work_limit_exceeded':budget[0]<0,'inventory_registration':'NOT_PERFORMED',
            'connectivity_status':'NOT_EVALUATED','authorization_status':'NOT_EVALUATED','runtime_state':'NOT_OBSERVED'}
    if request is not None:
        from backend.iac.managed_service_request import evaluate_request
        projection['request_evaluation']=evaluate_request(
            request,result,raw_by_address,status,restricted,source,resolve,context_complete=context_complete and budget[0]>=0)
    return projection


def hcl_scope_restricted(attributes):
    """Shared conservative scope check for unmodeled resource context."""
    return bool(set(attributes) & {'provider', 'region', 'count', 'for_each'}) or has_hcl_dynamic(attributes)


def has_hcl_dynamic(value):
    """Recognize nested templates, including a traversal that exceeds the limit."""
    pending = [value]
    work = 0
    while pending:
        value = pending.pop()
        work += 1
        if work > MAX_WORK:
            return True
        if isinstance(value, dict):
            if 'dynamic' in value or len(value) + len(pending) + work > MAX_WORK:
                return True
            pending.extend(value.values())
        elif isinstance(value, list):
            if len(value) + len(pending) + work > MAX_WORK:
                return True
            pending.extend(value)
    return False


def project_hcl_services(resources, *, request=None, flattened_module_references=False, context_complete=True):
    if len(resources)>MAX_ROWS:
        raise ValueError('Managed service resource limit exceeded')
    # Count across all input rows, before provider filtering. A duplicate address
    # must not be silently resolved by input order, even if only one row is AWS.
    counts=Counter(r.id for r in resources)
    ambiguous={a for a,n in counts.items() if n>1}
    idx={r.id:r for r in resources if r.provider=='aws' and resource_kind(r.id) and len(r.id)<=1000}
    restricted_addresses = {a for a,r in idx.items() if a in ambiguous or hcl_scope_restricted(r.attributes)}
    def restricted(r):
        return r.id in restricted_addresses
    def status(a,f):
        if a in ambiguous:return 'UNRESOLVED_DECLARATION_CONTEXT'
        return 'HCL_PRESENT_UNVERIFIED' if f in idx[a].attributes else 'NOT_PROVIDED'
    def resolve(a,value,kinds,identities):
        if restricted(idx[a]):return None
        for attr in identities:
            t=parse_reference(value,attribute=attr,wrapped_only=True,aws_only=True)
            if t in idx and resource_kind(t) in kinds and not restricted(idx[t]):
                # The module loader has already scoped direct references and
                # validated cross-scope accesses through inputs and outputs.
                if (flattened_module_references
                        or _MODULE_SCOPE.match(a).group() == _MODULE_SCOPE.match(t).group()):
                    return t
        return None
    return _projection([(a,resource_kind(a),{} if a in ambiguous else r.attributes) for a,r in idx.items() if resource_kind(a) in CONTRACT],
                       'TERRAFORM_HCL',status,resolve,lambda a:restricted(idx[a]),request=request,
                       context_complete=(context_complete and not ambiguous
                                         and all(r.id in idx for r in resources if resource_kind(r.id) in CONTRACT)))


def project_plan_services(parsed, changes, *, masked, request=None, context_complete=True):
    """Use the existing Plan adapter's validated rows and conservative masks."""
    if len(parsed)>MAX_ROWS:
        raise ValueError('Managed service resource limit exceeded')
    idx={rid:(row,values,u,cs,s) for row,rid,values,u,cs,s in parsed
         if rid==row['address'] and resource_kind(rid)==row['type']}
    def status(a,f):
        row,values,u,cs,s=idx[a]
        if masked(cs,f) or masked(s,f):return 'SENSITIVE'
        if masked(u,f):return 'UNKNOWN_AFTER_APPLY'
        c=changes.get(a,{})
        if c.get('actions') not in (['no-op'],['create'],['update'],['delete','create'],['create','delete']) or not {'after_unknown','after_sensitive'}<=c.keys():
            return 'UNRESOLVED_REFERENCE_OR_VALUE'
        if request is not None:
            # Request evaluation requires agreement with explicit change-side values,
            # beyond ordinary projection's candidate-level checks.
            after=c.get('after')
            if not isinstance(row.get('sensitive_values'),dict) or not isinstance(c.get('after_unknown'),dict) or not isinstance(c.get('after_sensitive'),dict) or not isinstance(after,dict) or (f in after)!=(f in values) or (f in values and after[f]!=values[f]):
                return 'UNRESOLVED_REFERENCE_OR_VALUE'
        return 'PLANNED_VALUE' if f in values and values[f] is not None and values[f]!='' else 'NOT_PROVIDED'
    identities={}
    allowed={(k,i) for _,_,ls in CONTRACT.values() for _,ks,ids,_ in ls for k in ks for i in ids}
    for a,(row,values,*_) in idx.items():
        for k,i in allowed:
            if k!=row['type'] or status(a,i)!='PLANNED_VALUE':continue
            v=values[i]
            if isinstance(v,str) and 0<len(v)<=1024 and '${' not in v and '%{' not in v:
                identities.setdefault((k,i,v),set()).add(a)
    def resolve(a,value,kinds,attrs):
        if '${' in value or '%{' in value:return None
        found=set().union(*(identities.get((k,i,value),set()) for k in kinds for i in attrs))
        return next(iter(found)) if len(found)==1 else None
    return _projection([(a,row['type'],values) for a,(row,values,*_) in idx.items() if row['type'] in CONTRACT],
                       'TERRAFORM_PLAN_JSON',status,resolve,request=request,context_complete=context_complete)
