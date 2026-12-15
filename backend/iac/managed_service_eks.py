"""Explicit offline Kubernetes declaration correlation, not Pod or Service state.

The caller associates declarations with a selected EKS cluster as a hypothesis.
No Kubernetes API, invented IP/UID, scheduling or traffic verdict.
"""
from ipaddress import IPv4Address
from backend.aws.eks_pod_evidence import name, obj, rows
from backend.aws.eks_service_evidence import labels, target_port
from backend.aws.eks_session_evidence import selector as matches_selector
from backend.iac.iam_policy_evaluation import _bounded_json, MAX_REQUEST
from backend.iac.managed_services import hcl_scope_restricted
from backend.iac.resource_address import resource_kind
from backend.models.service_config import valid_port
from backend.iac.kubernetes_yaml import declaration_input


WORKLOAD_KINDS = frozenset({("v1", "Pod"), ("apps/v1", "Deployment"),
                            ("apps/v1", "StatefulSet"), ("apps/v1", "DaemonSet")})

def _shape(value, required, optional=()):
    value = obj(value)
    if not set(required) <= set(value) <= set(required) | set(optional):
        raise ValueError('Unsupported Kubernetes declaration fields')
    return value


def declaration_rows(value, kinds, limit=50):
    """Accept old arrays or bounded native Kubernetes List JSON envelopes.

    No nested lists, inferred item types, metadata removal or item filtering.
    A typed list must contain only explicit declarations of its declared type.
    This is input normalization, not an API listing or completeness observation.
    """
    value = declaration_input(value, collection=True)
    if isinstance(value, list):
        items = rows(value)
        if len(items) > limit:
            raise ValueError('Kubernetes declaration limit')
        return items
    envelope = _shape(value, ('apiVersion', 'kind', 'items'), ('metadata',))
    if envelope.get('metadata', {}) != {}:
        raise ValueError('Unsupported Kubernetes List metadata')
    version, kind = envelope['apiVersion'], envelope['kind']
    if type(version) is not str or type(kind) is not str:
        raise ValueError('Invalid Kubernetes List type')
    if (version, kind) == ('v1', 'List'):
        allowed = kinds
    else:
        allowed = {(v, k) for v, k in kinds if version == v and kind == k + 'List'}
        if not allowed:
            raise ValueError('Unsupported Kubernetes List type')
    items = rows(envelope['items'])
    if len(items) > limit:
        raise ValueError('Kubernetes declaration limit')
    for item in items:
        v, k = item.get('apiVersion'), item.get('kind')
        if type(v) is not str or type(k) is not str or (v, k) not in allowed:
            raise ValueError('Unexpected Kubernetes List item type')
    return items


def _meta(value):
    m = _shape(value, ('name', 'namespace'), ('labels',))
    if not name(m['name']) or not name(m['namespace']):
        raise ValueError('Explicit Kubernetes namespace and name required')
    labels(m.get('labels', {}))
    return m


def _ports(value):
    p = rows(value)
    if not 1 <= len(p) <= 50:
        raise ValueError('Invalid declared ports')
    for item in p:
        _shape(item, ('port',), ('name', 'protocol', 'targetPort'))
        if not valid_port(item['port']) or item.get('protocol', 'TCP') not in ('TCP', 'UDP', 'SCTP'):
            raise ValueError('Invalid Service port')
        if 'name' in item and not name(item['name']):
            raise ValueError('Invalid Service port name')
        if 'targetPort' in item and not (valid_port(item['targetPort']) or name(item['targetPort'])):
            raise ValueError('Invalid targetPort')
    return p


def read_eks_request(raw):
    q = _shape(_bounded_json(raw, MAX_REQUEST), ('kind','address','assume_cluster_association','service','workloads','service_port'))
    if q['kind'] != 'EKS_WORKLOAD' or resource_kind(q['address']) != 'aws_eks_cluster' or len(q['address']) > 1000 or type(q['assume_cluster_association']) is not bool or not valid_port(q['service_port']):
        raise ValueError('Invalid EKS workload request')
    q['service'] = declaration_input(q['service'])
    svc = _shape(q['service'], ('apiVersion','kind','metadata','spec'))
    if svc['apiVersion'] != 'v1' or svc['kind'] != 'Service':
        raise ValueError('Expected v1 Service declaration')
    _meta(svc['metadata'])
    spec = _shape(svc['spec'], ('selector','ports'), ('type','internalTrafficPolicy','sessionAffinity','ipFamilyPolicy','ipFamilies','publishNotReadyAddresses','clusterIP','clusterIPs'))
    selector = labels(spec['selector'])
    if not selector or len(selector)>50:
        raise ValueError('Nonempty bounded Service selector required')
    _ports(spec['ports'])
    workloads = declaration_rows(q['workloads'], WORKLOAD_KINDS)
    q['workloads'] = workloads
    keys=set()
    for w in workloads:
        _shape(w, ('apiVersion','kind','metadata','spec'))
        m=_meta(w['metadata'])
        if (w['apiVersion'],w['kind']) not in WORKLOAD_KINDS:
            raise ValueError('Unsupported workload kind')
        key=(w['kind'],m['namespace'],m['name'])
        if key in keys: raise ValueError('Duplicate workload declaration')
        keys.add(key)
        obj(w['spec'])
    return q


def _pod_template(w):
    """A declaration subset only; no mutation, admission, or controller simulation."""
    spec = w['spec']
    if w['kind']!='Pod':
        kind=w['kind']
        required=('selector','template') + (('serviceName',) if kind=='StatefulSet' else ())
        optional=('replicas',) if kind in ('Deployment','StatefulSet') else ()
        _shape(spec, required, optional)
        if kind=='StatefulSet' and not name(spec['serviceName']): raise ValueError('Invalid StatefulSet serviceName')
        if kind in ('Deployment','StatefulSet'):
            replicas=spec.get('replicas',1)
            if type(replicas) is not int or not 0<=replicas<=100000: raise ValueError('Invalid replicas')
            if replicas==0: return None
        sel=_shape(spec['selector'], (), ('matchLabels','matchExpressions'))
        template=_shape(spec['template'],('metadata','spec'))
        labs=labels(_shape(template['metadata'],('labels',))['labels'])
        if not (sel.get('matchLabels') or sel.get('matchExpressions')) or not matches_selector(sel,labs):
            raise ValueError('Controller selector mismatch')
        spec=template['spec']
    else:
        labs=labels(w['metadata'].get('labels',{}))
    # Accept only an explicitly bounded pod spec subset. Ignore image/env content
    # for port correlation; never return them or infer runtime listeners.
    spec=_shape(spec,('containers',),('hostNetwork',))
    if spec.get('hostNetwork',False) is not False: raise ValueError('Unsupported host network')
    containers=rows(spec['containers'])
    if not 1<=len(containers)<=50: raise ValueError('Container limit')
    names=set()
    for c in containers:
        _shape(c,('name',),('image','ports','env','args','command','resources'))
        if not name(c['name']) or c['name'] in names: raise ValueError('Invalid container name')
        names.add(c['name'])
        ports=rows(c.get('ports',[]))
        if len(ports)>50: raise ValueError('Container port limit')
        for p in ports:
            _shape(p,('containerPort',),('name','protocol'))
            if not valid_port(p['containerPort']) or p.get('protocol','TCP') not in ('TCP','UDP','SCTP') or ('name' in p and not name(p['name'])): raise ValueError('Invalid container port')
    return labs,{'spec':spec}


def _explicit_cluster_ip_supported(spec):
    # A literal single-stack IPv4 is a declaration only. Do not output it or
    # assume allocation; headless, dual-stack and inconsistent fields stay unknown.
    if 'clusterIP' not in spec:
        return 'clusterIPs' not in spec
    value = spec['clusterIP']
    if type(value) is not str:
        return False
    try:
        ip = IPv4Address(value)
    except ValueError:
        return False
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved:
        return False
    return 'clusterIPs' not in spec or spec['clusterIPs'] == [value]


def _selected_hcl_cluster(resources, address, closed_local_modules):
    if len(resources) > 300 or len({r.id for r in resources}) != len(resources):
        raise ValueError('Invalid resource scope')
    if closed_local_modules is False:
        return 'LOCAL_MODULE_CONTEXT_UNCONFIRMED'
    cluster = next((row for row in resources if row.id == address and row.provider == 'aws'), None)
    if (cluster is None or hcl_scope_restricted(cluster.attributes)
            or (closed_local_modules is None and (address.count('.') != 1 or '[' in address))):
        return 'EKS_CLUSTER_DECLARATION_UNAVAILABLE'
    return None


def evaluate_hcl_eks_workload(resources, raw, *, closed_local_modules=None):
    q=read_eks_request(raw)
    address=q['address']
    out={'schema':'cloudpath-iac-eks-workload-v1','kind':'EKS_WORKLOAD','layer':'HYPOTHETICAL','address':None,
         'status':'UNKNOWN','reason':'EKS_CLUSTER_DECLARATION_UNAVAILABLE','candidates':[], 'unresolved_workload_count':0,
         'authorization_status':'UNKNOWN','connectivity_status':'NOT_EVALUATED','runtime_state':'NOT_OBSERVED',
         'inventory_registration':'NOT_PERFORMED','complete':False,'association_basis':'EXPLICIT_HYPOTHESIS_NOT_OBSERVED',
         'endpoint_registration':'NOT_OBSERVED'}
    def stop(reason):return dict(out,reason=reason)
    missing = _selected_hcl_cluster(resources, address, closed_local_modules)
    if missing:
        return stop(missing)
    out['address']=address
    if not q['assume_cluster_association']:return stop('CLUSTER_ASSOCIATION_NOT_ASSERTED')
    service=q['service']; spec=service['spec']; namespace=service['metadata']['namespace']
    if (not _explicit_cluster_ip_supported(spec) or spec.get('type','ClusterIP')!='ClusterIP' or spec.get('internalTrafficPolicy','Cluster')!='Cluster' or spec.get('sessionAffinity','None')!='None' or spec.get('ipFamilyPolicy','SingleStack')!='SingleStack' or spec.get('ipFamilies',['IPv4'])!=['IPv4'] or spec.get('publishNotReadyAddresses',False) is not False):
        return stop('SERVICE_PROFILE_UNSUPPORTED')
    ports=[p for p in spec['ports'] if p.get('protocol','TCP')=='TCP' and p['port']==q['service_port']]
    if len(ports)!=1:return stop('SERVICE_TCP_PORT_UNCONFIRMED')
    for i,w in enumerate(q['workloads']):
        if w['metadata']['namespace']!=namespace:continue
        try:
            template=_pod_template(w)
            if template is None:continue
            labs,pod=template
            if not all(labs.get(k)==v for k,v in spec['selector'].items()):continue
            port=target_port(ports[0],pod)
            if not valid_port(port):raise ValueError('Target port unresolved')
            out['candidates'].append({'workload_index':i,'kind':w['kind'],'target_port':port})
        except ValueError:
            out['unresolved_workload_count']+=1
    if out['unresolved_workload_count']:return stop('WORKLOAD_DECLARATION_INCOMPLETE')
    if not out['candidates']:return stop('NO_SELECTOR_MATCH_CANDIDATE')
    return dict(out,status='WORKLOAD_BINDING_CANDIDATES',reason='DECLARED_SELECTOR_AND_TCP_TARGET_PORT_ONLY')
