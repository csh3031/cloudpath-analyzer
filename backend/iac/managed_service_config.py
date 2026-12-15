"""Value-minimized planned configuration, never a deployed service verdict."""
import json
import re
from backend.models.service_config import (valid_port, supported_listener, supported_target, awsvpc_tcp_mapping,
    RDS_ENGINES, RDS_CLUSTER_ENGINES, ENDPOINT_TYPES, ECS_LAUNCH_TYPES)

BOOL = object()
PORT = object()
COUNT = object()
IP = ('ipv4','ipv6','dualstack','dualstack-without-public-ipv4')
PROTOCOL = ('HTTP','HTTPS','TCP','TLS','UDP','TCP_UDP','GENEVE')
SCHEMAS = {}


def schema(kinds, **fields):
    for kind in kinds.split():
        SCHEMAS[kind] = fields


schema('aws_lb aws_alb', load_balancer_type=('application','network','gateway'), internal=BOOL, ip_address_type=IP)
schema('aws_lb_listener aws_alb_listener aws_lb_target_group aws_alb_target_group', port=PORT, protocol=PROTOCOL)
for k in ('aws_lb_target_group','aws_alb_target_group'):
    SCHEMAS[k] = dict(SCHEMAS[k], target_type=('instance','ip','lambda','alb'), ip_address_type=IP)
schema('aws_ecs_service', launch_type=ECS_LAUNCH_TYPES+('EXTERNAL',), desired_count=COUNT, **{'network_configuration.assign_public_ip':BOOL,'load_balancer.container_port':PORT})
schema('aws_ecs_task_definition', network_mode=('awsvpc','bridge','host','none'))
for k in ('aws_lb_listener','aws_alb_listener'):
    SCHEMAS[k]=dict(SCHEMAS[k], **{'default_action.type':('forward','redirect','fixed-response','authenticate-oidc','authenticate-cognito')})
schema('aws_eks_cluster', **{'vpc_config.endpoint_public_access':BOOL,'vpc_config.endpoint_private_access':BOOL})
schema('aws_eks_node_group', capacity_type=('ON_DEMAND','SPOT','CAPACITY_BLOCK'))
schema('aws_db_instance', engine=RDS_ENGINES+RDS_CLUSTER_ENGINES, port=PORT, publicly_accessible=BOOL, network_type=('IPV4','DUAL'), multi_az=BOOL)
schema('aws_rds_cluster', engine=RDS_CLUSTER_ENGINES, port=PORT, network_type=('IPV4','DUAL'))
schema('aws_rds_cluster_instance', engine=RDS_CLUSTER_ENGINES, publicly_accessible=BOOL)
schema('aws_s3_bucket_public_access_block', block_public_acls=BOOL, block_public_policy=BOOL, ignore_public_acls=BOOL, restrict_public_buckets=BOOL)
schema('aws_s3_bucket_acl', acl=('private','public-read','public-read-write','authenticated-read','aws-exec-read','bucket-owner-read','bucket-owner-full-control','log-delivery-write'))
schema('aws_vpc_endpoint', vpc_endpoint_type=ENDPOINT_TYPES+('GatewayLoadBalancer','Resource','ServiceNetwork'), private_dns_enabled=BOOL, ip_address_type=IP)


def _valid(rule, value):
    if rule is BOOL:
        return type(value) is bool
    if rule is PORT:
        return valid_port(value)
    if rule is COUNT:
        return type(value) is int and 0 <= value <= 1000000
    return type(value) is str and len(value)<=64 and value in rule


def allowed_hcl_config_value(kind, path, value):
    """Bound resolved HCL values used by managed-service projections."""
    # These declarations are needed to qualify a module cluster. They do not
    # enter the value-minimized configuration projection below.
    if kind == 'aws_eks_cluster' and type(value) is str:
        if path == ('name',):
            return bool(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,99}', value, re.ASCII))
        if path == ('version',):
            return bool(re.fullmatch(r'1\.[1-9][0-9]{0,2}', value, re.ASCII))
    if len(path) == 1:
        field = path[0]
    elif len(path) == 3 and type(path[1]) is int:
        field = f'{path[0]}.{path[2]}'
    else:
        return False
    rule = SCHEMAS.get(kind, {}).get(field)
    return rule is not None and _valid(rule, value)


def normalize(kind, attrs, state, *, restricted=False):
    """Only emit explicitly allowlisted scalars, no defaults or arbitrary strings.
    HCL values remain literal candidates, not provider-resolved or non-sensitive assertions.
    Whole-field Plan masking is supplied by the validated adapter.
    """
    result = {}
    for field,rule in SCHEMAS.get(kind,{}).items():
        parts=field.split('.'); status=state(parts[0])
        row={'status':status}
        if status in ('PLANNED_VALUE','HCL_PRESENT_UNVERIFIED'):
            value=attrs.get(parts[0])
            if len(parts)==2:
                if isinstance(value,list) and len(value)==1 and isinstance(value[0],dict):
                    value=value[0].get(parts[1])
                else:
                    value=None
            if restricted:
                row['status']='UNRESOLVED_DECLARATION_CONTEXT'
            elif _valid(rule,value):
                row.update(status='PLANNED_CONFIG_CANDIDATE' if status=='PLANNED_VALUE' else 'HCL_LITERAL_CANDIDATE',value=value)
            else:
                row['status']='UNRESOLVED_OR_UNSUPPORTED_CONFIG'
        result[field]=row
    return result


def _unique_object(pairs):
    obj={}
    for k,v in pairs:
        if k in obj:raise ValueError('duplicate key')
        obj[k]=v
    return obj


def ecs_mapping_status(service, task, port):
    """Bounded, exact local binding correlation; never export names or JSON."""
    if type(port) is not int:return 'UNKNOWN'
    blocks=service.get('load_balancer')
    raw=task.get('container_definitions')
    if not isinstance(blocks,list) or len(blocks)!=1 or not isinstance(blocks[0],dict):return 'UNKNOWN'
    name=blocks[0].get('container_name')
    if not isinstance(name,str) or not 0<len(name)<=255 or '${' in name or '%{' in name:return 'UNKNOWN'
    if not isinstance(raw,str) or len(raw)>262144 or '${' in raw or '%{' in raw:return 'UNKNOWN'
    try:
        containers=json.loads(raw,object_pairs_hook=_unique_object,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite')))
    except (ValueError,RecursionError):return 'UNKNOWN'
    if not isinstance(containers,list) or len(containers)>100 or any(not isinstance(c,dict) for c in containers):return 'UNKNOWN'
    found=[c for c in containers if c.get('name')==name]
    if len(found)!=1:return 'UNKNOWN'
    mappings=found[0].get('portMappings')
    if not isinstance(mappings,list) or len(mappings)>100 or any(not isinstance(m,dict) for m in mappings):return 'UNKNOWN'
    # No Terraform/provider defaults in planned candidate evidence.
    if any(not {'containerPort','hostPort','protocol'}<=m.keys() for m in mappings):return 'UNKNOWN'
    return 'SUPPORTED_CONFIG_CANDIDATE' if sum(awsvpc_tcp_mapping(m,port) for m in mappings)==1 else 'OUTSIDE_EVALUATOR_PROFILE'


def config_checks(rows, raw_by_address, state):
    """Check only known configuration predicates on candidate links, not a path."""
    by_address={r['address']:r for r in rows}
    def val(row, field):
        return row.get('configuration',{}).get(field,{}).get('value')
    def linked(row,path):
        rel=next((x for x in row['relationships'] if x['path']==path),None)
        if not rel or len(rel['targets'])!=1 or rel['evidence']=='NOT_ESTABLISHED':return None
        return by_address.get(rel['targets'][0])
    def check(name,values,predicate):
        return {'check':name,'status':('UNKNOWN' if any(v is None for v in values) else
            'SUPPORTED_CONFIG_CANDIDATE' if predicate(*values) else 'OUTSIDE_EVALUATOR_PROFILE')}
    for row in rows:
        k=row['kind']; checks=[]
        if k in ('aws_lb_listener','aws_alb_listener'):
            lb=linked(row,'load_balancer_arn') or {}
            kind,protocol=val(lb,'load_balancer_type'),val(row,'protocol')
            checks.append(check('ELBV2_LISTENER_PROFILE',[kind,protocol,val(row,'port')],lambda k,p,n:supported_listener(k,p) and valid_port(n)))
            # Direct default action only; do not select weighted targets or rules.
            actions=raw_by_address[row['address']].get('default_action')
            direct=(val(row,'default_action.type')=='forward' and isinstance(actions,list) and len(actions)==1
                    and isinstance(actions[0],dict) and 'forward' not in actions[0])
            tg=(linked(row,'default_action.*.target_group_arn') or {}) if direct else {}
            checks.append(check('ELBV2_DIRECT_TARGET_PROFILE',[kind,protocol,val(tg,'protocol'),val(tg,'target_type'),val(tg,'port'),val(tg,'ip_address_type')],supported_target))
        elif k=='aws_ecs_service':
            task=linked(row,'task_definition') or {}
            checks.append(check('ECS_AWSVPC_PROFILE',[val(row,'launch_type'),val(task,'network_mode')],lambda l,n:l in ECS_LAUNCH_TYPES and n=='awsvpc'))
            mapping='UNKNOWN'
            if checks[-1]['status']=='SUPPORTED_CONFIG_CANDIDATE' and state(task['address'],'container_definitions') in ('PLANNED_VALUE','HCL_PRESENT_UNVERIFIED') and state(row['address'],'load_balancer') in ('PLANNED_VALUE','HCL_PRESENT_UNVERIFIED'):
                mapping=ecs_mapping_status(raw_by_address[row['address']],raw_by_address[task['address']],val(row,'load_balancer.container_port'))
            checks.append({'check':'ECS_EXPLICIT_TCP_MAPPING_PROFILE','status':mapping})
        elif k=='aws_db_instance':
            checks.append(check('RDS_PRIVATE_IPV4_PROFILE',[val(row,'engine'),val(row,'port'),val(row,'publicly_accessible'),val(row,'network_type')],lambda e,p,a,n:e in RDS_ENGINES+RDS_CLUSTER_ENGINES and valid_port(p) and a is False and n=='IPV4'))
        elif k=='aws_rds_cluster':
            checks.append(check('RDS_CLUSTER_IPV4_PROFILE',[val(row,'engine'),val(row,'port'),val(row,'network_type')],lambda e,p,n:e in RDS_CLUSTER_ENGINES and valid_port(p) and n=='IPV4'))
        elif k=='aws_vpc_endpoint':
            checks.append(check('ENDPOINT_IPV4_TYPE_PROFILE',[val(row,'vpc_endpoint_type'),val(row,'ip_address_type')],lambda t,i:t in ENDPOINT_TYPES and i=='ipv4'))
        row['configuration_checks']=checks
