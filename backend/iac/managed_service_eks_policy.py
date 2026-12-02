"""Bounded, hypothetical Kubernetes policy declaration evaluation.

No synthesized Pod IP/UID, cluster reads, CNI enforcement or traffic verdict.
Reuse the observed-evidence engine's pure selector/rule/policy functions.
"""
from ipaddress import ip_network
import json
from backend.aws.eks_pod_evidence import name, rows
from backend.aws.eks_service_evidence import labels
from backend.aws.eks_session_evidence import selector, policy_check
from backend.iac.iam_policy_evaluation import _bounded_json, MAX_REQUEST
from backend.iac.managed_service_eks import _shape, _meta, _pod_template, WORKLOAD_KINDS, declaration_rows, read_eks_request, evaluate_hcl_eks_workload
from backend.iac.resource_address import resource_kind
from backend.models.service_config import valid_port
from backend.iac.kubernetes_yaml import declaration_input


def _selector(value):
    # Validate even when a rule does not select the two example workloads.
    selector(value, {})


def _binding_request(q, binding):
    return json.dumps({'kind':'EKS_WORKLOAD','address':q['address'],
                       'assume_cluster_association':q['assumptions']['cluster_association'],
                       'service':binding['service'],'service_port':binding['service_port'],
                       'workloads':[q['destination']]}, ensure_ascii=True, allow_nan=False).encode()


def read_eks_policy(raw):
    q = _shape(_bounded_json(raw, MAX_REQUEST), ('kind','address','assumptions','namespaces','source','destination','destination_port','networkPolicies'), ('service_binding',))
    if q['kind'] != 'EKS_POLICY' or resource_kind(q['address']) != 'aws_eks_cluster' or len(q['address']) > 1000 or not valid_port(q['destination_port']):
        raise ValueError('Invalid EKS policy request')
    assumptions = _shape(q['assumptions'], ('cluster_association','complete_policy_set','complete_namespace_and_pod_labels','direct_pod_tcp'))
    if any(type(v) is not bool for v in assumptions.values()):
        raise ValueError('Explicit boolean assumptions required')
    namespaces = {}
    q['namespaces'] = declaration_rows(q['namespaces'], {('v1', 'Namespace')})
    for ns in q['namespaces']:
        # Accept a bounded native Namespace JSON declaration as well as the
        # original normalized input. Never invent admission-generated labels.
        if 'apiVersion' in ns or 'kind' in ns or 'metadata' in ns:
            ns = _shape(ns, ('apiVersion','kind','metadata'), ('spec',))
            if ns['apiVersion'] != 'v1' or ns['kind'] != 'Namespace' or ns.get('spec', {}) != {}:
                raise ValueError('Unsupported Namespace declaration')
            ns = _shape(ns['metadata'], ('name','labels'))
        else:
            ns = _shape(ns, ('name','labels'))
        n = ns['name']; labs = labels(ns['labels'])
        if not name(n) or n in namespaces or labs.get('kubernetes.io/metadata.name') != n:
            raise ValueError('Unique namespace with explicit name label required')
        namespaces[n] = {'metadata':{'labels':labs}}
    if not 1 <= len(namespaces) <= 50:
        raise ValueError('Namespace limit')
    identities = []
    for field in ('source', 'destination'):
        q[field] = declaration_input(q[field])
    for w in (q['source'], q['destination']):
        _shape(w, ('apiVersion','kind','metadata','spec'))
        if (w['apiVersion'],w['kind']) not in WORKLOAD_KINDS:
            raise ValueError('Unsupported workload kind')
        m = _meta(w['metadata'])
        if m['namespace'] not in namespaces: raise ValueError('Missing workload namespace')
        identities.append((m['namespace'],m['name'],w['kind']))
    if identities[0] == identities[1]: raise ValueError('Distinct workload declarations required')
    if 'service_binding' in q:
        binding = _shape(q['service_binding'], ('service','service_port'))
        binding['service'] = declaration_input(binding['service'])
        read_eks_request(_binding_request(q, binding))
    policies = {}
    q['networkPolicies'] = declaration_rows(q['networkPolicies'], {('networking.k8s.io/v1', 'NetworkPolicy')})
    for p in q['networkPolicies']:
        _shape(p, ('apiVersion','kind','metadata','spec'))
        if p['apiVersion'] != 'networking.k8s.io/v1' or p['kind'] != 'NetworkPolicy': raise ValueError('Unsupported policy kind')
        m = _meta(p['metadata']); key = (m['namespace'],m['name'])
        if key in policies or key[0] not in namespaces: raise ValueError('Duplicate policy or missing namespace')
        spec = _shape(p['spec'], ('podSelector',), ('policyTypes','ingress','egress'))
        _selector(spec['podSelector'])
        if 'policyTypes' in spec:
            types = spec['policyTypes']
            if not isinstance(types,list) or not types or any(t not in ('Ingress','Egress') for t in types) or len(set(types))!=len(types): raise ValueError('Invalid policy types')
            if any(spec.get(d.lower()) and d not in types for d in ('Ingress','Egress')): raise ValueError('Policy types and rules disagree')
        # Validate supported selectors. Named ports may be resolved from the
        # destination declaration; Pod ipBlock remains unresolved.
        for direction, peer_key in (('ingress','from'),('egress','to')):
            rules = rows(spec.get(direction,[]))
            if len(rules)>50: raise ValueError('Policy rule limit')
            for rule in rules:
                _shape(rule, (), (peer_key,'ports'))
                for peer in rows(rule.get(peer_key,[])):
                    _shape(peer, (), ('podSelector','namespaceSelector','ipBlock'))
                    if 'ipBlock' in peer:
                        if set(peer)!={'ipBlock'}: raise ValueError('Invalid combined IP block')
                        block = _shape(peer['ipBlock'], ('cidr',), ('except',))
                        if not isinstance(block['cidr'],str) or not isinstance(block.get('except',[]),list): raise ValueError('Invalid IP block')
                        net=ip_network(block['cidr'])
                        for exc in block.get('except',[]):
                            if not isinstance(exc,str): raise ValueError('Invalid exclusion')
                            sub=ip_network(exc)
                            if net.version!=sub.version or sub==net or not sub.subnet_of(net): raise ValueError('Invalid exclusion')
                    for k in ('podSelector','namespaceSelector'):
                        if k in peer: _selector(peer[k])
                for port in rows(rule.get('ports',[])):
                    _shape(port, (), ('protocol','port','endPort'))
                    if port.get('protocol','TCP') not in ('TCP','UDP','SCTP'): raise ValueError('Invalid protocol')
                    if 'port' in port and not (valid_port(port['port']) or name(port['port'])): raise ValueError('Invalid policy port')
                    if 'endPort' in port and not (valid_port(port.get('port')) and valid_port(port['endPort']) and port['endPort']>=port['port']): raise ValueError('Invalid port range')
        policies[key] = p
    return q, namespaces, policies


def evaluate_hcl_eks_policy(resources, raw):
    q, namespaces, policies = read_eks_policy(raw)
    out = {'schema':'cloudpath-iac-eks-policy-v1','kind':'EKS_POLICY','layer':'HYPOTHETICAL','address':None,
           'status':'UNKNOWN','reason':'EKS_CLUSTER_DECLARATION_UNAVAILABLE','policy_prediction':'UNKNOWN','directions':[],
           'authorization_status':'UNKNOWN','connectivity_status':'NOT_EVALUATED','runtime_state':'NOT_OBSERVED',
           'inventory_registration':'NOT_PERFORMED','complete':False,'enforcement':'NOT_OBSERVED'}
    if len(resources)>300 or len({r.id for r in resources})!=len(resources): raise ValueError('Invalid resource scope')
    selected=[r for r in resources if r.id==q['address'] and r.provider=='aws' and r.id.count('.')==1 and '[' not in r.id]
    if len(selected)!=1 or set(selected[0].attributes)&{'provider','region','count','for_each','dynamic'}: return out
    out['address']=q['address']
    if not all(q['assumptions'].values()): return dict(out,reason='EXPLICIT_POLICY_HYPOTHESIS_REQUIRED')
    endpoints=[]
    for w in (q['source'],q['destination']):
        try:
            template=_pod_template(w)
            if template is None: raise ValueError('No workload template')
            labs,pod=template
            endpoints.append({'metadata':{'namespace':w['metadata']['namespace'],'labels':labs},'spec':pod['spec']})
        except ValueError: return dict(out,reason='WORKLOAD_DECLARATION_INCOMPLETE')
    source,destination=endpoints
    if 'service_binding' in q:
        binding=q['service_binding']
        result=evaluate_hcl_eks_workload(resources,_binding_request(q,binding))
        if result['status']!='WORKLOAD_BINDING_CANDIDATES' or len(result['candidates'])!=1:
            return dict(out,reason='SERVICE_BINDING_UNRESOLVED')
        port=result['candidates'][0]['target_port']
        if port!=q['destination_port']:
            return dict(out,reason='SERVICE_TARGET_PORT_CONFLICT')
        out['service_binding']={'status':'DECLARED_PORT_MATCH_CANDIDATE',
                                'service_port':binding['service_port'],'target_port':port,
                                'translation_status':'NOT_EVALUATED','endpoint_registration':'NOT_OBSERVED'}
    for direction, local, peer in (('Egress',source,destination),('Ingress',destination,source)):
        decision=policy_check(policies,local,peer,namespaces,direction,destination,q['destination_port'],resolve_named_ports=True)
        # No names, label values, IPs or policy text are returned.
        out['directions'].append({'direction':direction,'status':decision['status'],'reason':decision['reason'],
                                  'selected_count':len(decision.get('selected_policies',[])),
                                  'matching_rule_count':len(decision.get('matching_rules',[])),
                                  'unresolved_rule_count':len(decision.get('unresolved_rules',[]))})
    statuses={d['status'] for d in out['directions']}
    prediction='BLOCKED' if 'BLOCKED' in statuses else 'ALLOW_CANDIDATE' if statuses=={'ALLOW_CANDIDATE'} else 'UNKNOWN'
    return dict(out,status='POLICY_DECLARATIONS_EVALUATED',reason=('HYPOTHETICAL_SERVICE_BOUND_POD_POLICY_ONLY' if 'service_binding' in out else 'HYPOTHETICAL_TCP_NETWORK_POLICY_ONLY'),policy_prediction=prediction)
