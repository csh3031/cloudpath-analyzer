"""Pure configuration predicates shared by planned and observed service checks.
No inventory, runtime state, credential, provider default or reachability inference.
"""
RDS_ENGINES = ('mysql','postgres','mariadb','oracle-ee','oracle-se2','sqlserver-ee','sqlserver-se','sqlserver-ex','sqlserver-web','db2-ae','db2-se')
RDS_CLUSTER_ENGINES = ('aurora-mysql','aurora-postgresql','mysql','postgres')
ENDPOINT_TYPES = ('Interface','Gateway')
ECS_LAUNCH_TYPES = ('EC2','FARGATE')


def valid_port(value):
    return type(value) is int and 1 <= value <= 65535


def supported_listener(kind, protocol):
    return protocol in {'application':('HTTP','HTTPS'),'network':('TCP','TLS')}.get(kind, ())


def supported_target(kind, listener_protocol, protocol, target_type, port, ip_type):
    allowed = ('HTTP','HTTPS') if kind=='application' else ('TCP',) if listener_protocol=='TCP' else ('TCP','TLS')
    return (supported_listener(kind, listener_protocol) and protocol in allowed and target_type in ('instance','ip')
            and valid_port(port) and ip_type=='ipv4')


def awsvpc_tcp_mapping(mapping, port):
    return (type(mapping.get('containerPort')) is int and mapping['containerPort']==port
            and mapping.get('protocol','tcp')=='tcp' and type(mapping.get('hostPort',port)) is int
            and mapping.get('hostPort',port)==port and 'containerPortRange' not in mapping)


def valid_forward_weight(value):
    return type(value) is int and 0 <= value <= 999
