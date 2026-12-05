"""Offline ClusterIP translation scenarios; never attest kube-proxy or CNI runtime state."""
import hashlib
from backend.aws.eks_pod_evidence import index, inspect_eks_pod, obj
from backend.aws.eks_service_cni_evidence import compare_hairpin_hooks
from backend.aws.eks_service_evidence import inspect_eks_service
from backend.aws.eks_session_evidence import (
    analyze_eks_pod_session, policy_check, policy_profile_supported, FORMAT as POLICY_FORMAT,
)
from backend.aws.peering_evidence import _load, _timestamp
from backend.aws.policy_evidence import _port
from backend.aws.prefix_list_evidence import load_prefix_lists
from backend.iac.plan_adapter import _read

FORMAT = 'cloudpath-eks-service-translation-v1'
HAIRPIN_FORMAT = 'cloudpath-eks-service-translation-v2'
HAIRPIN_CNI_FORMAT = 'cloudpath-eks-service-translation-v3'
PROFILE = {'proxy_mode':'iptables', 'cluster_internal_ipv4':True,
           'proxy_rules_assumed_current':True, 'no_alternate_proxy_or_mesh':True,
           'cross_node_source_ip_and_port_preserved':True,
           'policy_backend_tuple_assumed':True, 'reverse_conntrack_assumed':True}
SAME_NODE_PROFILE = {
    **PROFILE,
    'same_node_source_ip_and_port_preserved': True,
    'same_node_veth_path_assumed': True,
}
MAX_BACKENDS = 32


def fingerprint(prefix, raw):
    return prefix + ':' + hashlib.sha256(raw).hexdigest()


def _matches_profile(profile, expected):
    return profile.keys() == expected.keys() and all(
        type(profile[key]) is type(value) and profile[key] == value
        for key, value in expected.items()
    )


def _service_port_restriction(service, service_port, backend_port):
    if backend_port != service_port:
        return 'VPC_CNI_SERVICE_CONTAINER_PORT_MISMATCH'
    if isinstance(service['target_port'], str) and service['target_port'] != service['port_name']:
        return 'VPC_CNI_NAMED_PORT_MISMATCH'
    return None


def _hairpin_backend_checks(eks, policy, source, port, *, include_hook_selection):
    """Check policy isolation independently of unsupported CNI hook tuples."""
    pod_key = (source['namespace'], source['pod_name'])
    pod = index(eks['pods'], True)[pod_key]
    namespaces = index(eks['namespaces'])
    policies = index(policy['networkPolicies'], True)
    profile_supported = policy_profile_supported(obj(policy['profile']), pod)
    valid_scope = all(namespace in namespaces for namespace, _ in policies)
    checks, selections = [], []
    for direction, stage in (('Egress', 'SOURCE_NETWORK_POLICY_EGRESS'),
                              ('Ingress', 'DESTINATION_NETWORK_POLICY_INGRESS')):
        reason = 'CNI_POLICY_APPLICABILITY_UNCONFIRMED'
        policy_uids = None
        if profile_supported and valid_scope:
            try:
                selection = policy_check(policies, pod, pod, namespaces, direction, pod, port)
                reason = ('NO_POLICY_ISOLATION' if selection['reason'] == 'NO_POLICY_ISOLATION'
                          else 'HAIRPIN_NETWORK_POLICY_TUPLE_UNCONFIRMED')
                if include_hook_selection and 'selected_policies' in selection:
                    policy_uids = tuple(policies[(pod_key[0], name)]['metadata']['uid']
                                        for name in selection['selected_policies'])
            except ValueError:
                reason = 'POLICY_SYNTAX_UNSUPPORTED'
        checks.append(dict(stage=stage, reason=reason,
                           status='ALLOW_CANDIDATE' if reason == 'NO_POLICY_ISOLATION' else 'UNKNOWN',
                           evaluation_mode='CONDITIONAL_CHECK'))
        selections.append(policy_uids)
    return checks, selections


def _evaluate_hairpin(row, binding, source, service, eks, policy, source_port, service_port, *, observation):
    pod_ip = source['endpoint']['private_ip']
    service_ip = service['cluster_ip']
    backend_port = row['candidate_destination']['port']
    node_ip = source['node']['private_ip']
    if not isinstance(binding, dict) or not _port(binding.get('translated_source_port')):
        row['reason'] = 'SERVICE_HAIRPIN_BINDING_MISMATCH'
        return
    translated_port = binding['translated_source_port']
    expected = {
        'service_uid': service['uid'], 'service_ip': service_ip, 'service_port': service_port,
        'pod_uid': source['pod']['uid'], 'node_uid': source['node']['uid'], 'backend_ip': pod_ip,
        'backend_port': backend_port, 'source_port': source_port, 'translated_source_ip': node_ip,
        'translated_source_port': translated_port, 'masquerade_to_node_ip_assumed': True,
    }
    if (row['pod_uid'] != source['pod']['uid'] or row['endpoint'] != source['endpoint']
            or not _matches_profile(binding, expected)):
        row['reason'] = 'SERVICE_HAIRPIN_BINDING_MISMATCH'
        return

    row.update(translation_status='CONDITIONAL_HAIRPIN_DNAT_SNAT_CANDIDATE',
               request_tuple=dict(source_ip=node_ip, source_port=translated_port, destination_ip=pod_ip,
                                  destination_port=backend_port),
               conditional_reply_tuple=dict(backend_source_ip=pod_ip, backend_source_port=backend_port,
                                            backend_destination_ip=node_ip, backend_destination_port=translated_port,
                                            client_visible_source_ip=service_ip, client_visible_source_port=service_port,
                                            destination_ip=pod_ip, destination_port=source_port),
               assumptions=['SERVICE_HAIRPIN_NODE_MASQUERADE_ASSUMED', 'NODE_LOCAL_DIRECT_VETH_ROUTING_ASSUMED',
                            'SERVICE_HAIRPIN_REVERSE_CONNTRACK_ASSUMED'])
    if restriction := _service_port_restriction(service, service_port, backend_port):
        row['reason'] = restriction
        return

    (egress, ingress), selections = _hairpin_backend_checks(
        eks, policy, source, backend_port, include_hook_selection=observation is not None)
    if observation is not None:
        document, timestamps = observation
        original = dict(source_ip=pod_ip, source_port=source_port, destination_ip=service_ip,
                        destination_port=service_port)
        row['cni_hook_evidence'] = compare_hairpin_hooks(
            document, pod_uid=source['pod']['uid'], node_uid=source['node']['uid'], service_uid=service['uid'],
            timestamps=timestamps, tuples=(original, row['request_tuple']), selections=selections)
    local = dict(stage='LOCAL_ROUTE', status='ALLOW_CANDIDATE', reason='CONDITIONAL_NODE_LOCAL_DELIVERY',
                 evaluation_mode='CONDITIONAL_CHECK')
    first_stop = next((check['stage'] for check in (egress, ingress) if check['status'] == 'UNKNOWN'), None)
    # VPC policies are outside the modeled veth path. Keep that structural
    # diagnosis independent of whether the translated request clears CNI.
    vpc_boundary = [dict(stage=stage, status='NOT_APPLICABLE', reason='CONDITIONAL_NODE_LOCAL_NO_VPC_BOUNDARY',
                         evaluation_mode='INDEPENDENT_CHECK')
                    for stage in ('SOURCE_SG_EGRESS', 'SOURCE_NACL_EGRESS',
                                  'DESTINATION_NACL_INGRESS', 'DESTINATION_SG_INGRESS')]
    reply = dict(stage='SERVICE_HAIRPIN_RETURN_TRANSLATION', status='CONDITIONAL',
                 reason='SERVICE_HAIRPIN_REVERSE_CONNTRACK_ASSUMED', evaluation_mode='CONDITIONAL_CHECK')
    row['backend_check'] = dict(
        path_kind='SAME_POD_SERVICE_HAIRPIN', scope='CONDITIONAL_SERVICE_HAIRPIN_BACKEND_LEG',
        request=[egress, *vpc_boundary[:2], local, *vpc_boundary[2:], ingress],
        request_status='UNKNOWN' if first_stop else 'CONDITIONAL_CANDIDATE', first_request_stop=first_stop,
        response=[] if first_stop else [reply],
        response_status='NOT_EVALUATED' if first_stop else 'CONDITIONAL_CANDIDATE',
        conditional_first_response_stop=None)
    if first_stop:
        row['reason'] = 'SERVICE_HAIRPIN_BACKEND_POLICY_UNCONFIRMED'
        if first_stop == egress['stage']:
            local['evaluation_mode'] = 'INDEPENDENT_CHECK'
            ingress['evaluation_mode'] = 'INDEPENDENT_CHECK'
    else:
        row.update(status='BACKEND_PATH_CANDIDATE', reason='SERVICE_HAIRPIN_BACKEND_CONDITIONAL')


def analyze_eks_service_session(inventory_raw, eks_raw, service_raw, policy_raw, translation_raw,
                                source_namespace, source_pod, service_namespace, service_name,
                                source_port, service_port, *, prefix_list_raw=None):
    if not _port(source_port) or not _port(service_port):
        raise ValueError('Explicit TCP ports required')
    identity, meta, _ = _load(inventory_raw)
    eks, svc_doc, policy, doc = map(_read, (eks_raw, service_raw, policy_raw, translation_raw))
    cni_hooks = doc.get('format') == HAIRPIN_CNI_FORMAT
    hairpin = cni_hooks or doc.get('format') == HAIRPIN_FORMAT
    fields = {'format','collected_at','eks_input_identity','service_input_identity','policy_input_identity','source_pod_uid','complete','profile'}
    if hairpin:
        fields.add('hairpin')
    if cni_hooks:
        fields.add('cni_hooks')
    if set(doc) != fields or doc['format'] not in (FORMAT, HAIRPIN_FORMAT, HAIRPIN_CNI_FORMAT):
        raise ValueError('Expected normalized Service translation assumptions wrapper')
    if set(policy) != {'format','collected_at','eks_input_identity','complete','profile','networkPolicies'} or policy['format'] != POLICY_FORMAT:
        raise ValueError('Expected normalized NetworkPolicy evidence wrapper')
    service = inspect_eks_service(inventory_raw, eks_raw, service_raw, service_namespace, service_name, service_port)
    source = inspect_eks_pod(inventory_raw, eks_raw, source_namespace, source_pod)
    times = [_timestamp(x['collected_at']) for x in (meta, eks, svc_doc, policy, doc)]
    policy_id = fingerprint('sha256-eks-network-policy-v1', policy_raw)
    out = dict(analysis_type='STATIC_AWS_EKS_SERVICE_TRANSLATION_SCENARIOS', input_identity=identity,
               eks_input_identity=source['eks_input_identity'], service_input_identity=service['service_input_identity'],
               policy_input_identity=policy_id, translation_input_identity=fingerprint(doc['format'].replace('cloudpath-', 'sha256-', 1),translation_raw),
               time_gap_seconds=(max(times)-min(times)).total_seconds(),
               source_endpoint=source, service_correlation=service,
               scenario=dict(source_namespace=source_namespace,source_pod=source_pod,service_namespace=service_namespace,
                             service_name=service_name,protocol='TCP',source_port=source_port,service_port=service_port),
               branches=[], backend_summary='NOT_EVALUATED', target_selection='NOT_EVALUATED',
               translation_status='NOT_EVALUATED', session_status='UNKNOWN', live_observation=False,
               limitations=['Offline assertions only; no observed kube-proxy rules, conntrack, CNI enforcement or actual target selection.',
                            'Single-stack ClusterIP TCP, iptables model; ordinary conditional backend tuples preserve source IP and port and assume reverse conntrack.',
                            'Cross-node and same-subnet direct candidates supported. Distinct Pods on the same node additionally require asserted source tuple preservation and node-local veth delivery.',
                            'The same-Pod candidate requires an explicitly bound node MASQUERADE tuple and reverse conntrack. Selected NetworkPolicies require additional CNI hook evidence.',
                            'Unequal Service/container ports with VPC CNI policy and alternate proxies remain unresolved.',
                            'Backend direct-Pod constraints are counterfactual checks, not proof of a delivered Service packet. No AWS/Kubernetes calls or packets.'])
    # Include the Service and translation snapshots in every list validation,
    # including nested direct-Pod checks. Never bind against the VIP itself.
    additional_times=(svc_doc['collected_at'],doc['collected_at'])
    _,prefix_summary=load_prefix_lists(prefix_list_raw,identity,meta['region'],meta['collected_at'],
        additional_times=(eks['collected_at'],policy['collected_at'],*additional_times))
    if prefix_summary is not None: out['prefix_list_evidence']=prefix_summary
    def unknown(reason): return dict(out,status='UNKNOWN',reason=reason)
    if doc['complete'] is not True or policy['complete'] is not True: return unknown('EVIDENCE_INCOMPLETE')
    if (doc['eks_input_identity']!=out['eks_input_identity'] or policy['eks_input_identity']!=out['eks_input_identity'] or
        doc['service_input_identity']!=out['service_input_identity'] or doc['policy_input_identity']!=policy_id):
        return unknown('EVIDENCE_IDENTITY_MISMATCH')
    if out['time_gap_seconds']>300: return unknown('SNAPSHOT_TIME_GAP')
    if source['status']!='POD_ENDPOINT_CANDIDATE': return unknown('SOURCE_POD_UNCONFIRMED')
    if doc['source_pod_uid']!=source['pod']['uid']: return unknown('SOURCE_POD_UID_MISMATCH')
    if service['status']!='SERVICE_ENDPOINT_CORRELATION_CANDIDATE': return unknown('SERVICE_CORRELATION_UNCONFIRMED')
    ready=[x for x in service['registrations'] if x['status']=='READY_ENDPOINT_CANDIDATE']
    if not ready or len(ready)>MAX_BACKENDS: return unknown('BACKEND_COUNT_OUT_OF_SCOPE')
    profile=obj(doc['profile'])
    same_node_supported = _matches_profile(profile, SAME_NODE_PROFILE)
    supported = same_node_supported or _matches_profile(profile, PROFILE)
    configuration = service['service']
    observation = (doc['cni_hooks'], times) if cni_hooks else None
    a=source['endpoint']; vip=configuration['cluster_ip']
    for reg in ready:
        b=reg['endpoint']; port=reg['registered_port']
        same_node = a['node_instance_id'] == b['node_instance_id']
        same_pod = source['pod']['uid'] == reg['pod_uid'] or a['private_ip'] == b['private_ip']
        row=dict(pod_name=reg['pod_name'],pod_uid=reg['pod_uid'],endpoint=b,
                 original_destination=dict(ip=vip,port=service_port),
                 candidate_destination=dict(ip=b['private_ip'],port=port),
                 translation_status='CONFIGURED_MAPPING_ONLY', request_tuple=None, conditional_reply_tuple=None,
                 backend_check=None, status='UNKNOWN',reason='TRANSLATION_PROFILE_UNCONFIRMED')
        if not supported: pass
        elif same_node_supported and same_pod and hairpin:
            _evaluate_hairpin(row, doc['hairpin'], source, configuration, eks, policy, source_port, service_port,
                              observation=observation)
        elif same_node_supported and same_pod:
            row['reason'] = 'SERVICE_HAIRPIN_TRANSLATION_UNRESOLVED'
        elif (same_node and not same_node_supported) or same_pod:
            row['reason']='CROSS_NODE_SUBNET_REQUIRED'
        else:
            if same_node:
                row['assumptions'] = [
                    'SAME_NODE_SOURCE_TUPLE_PRESERVATION_ASSUMED',
                    'NODE_LOCAL_DIRECT_VETH_ROUTING_ASSUMED',
                    'POLICY_BACKEND_TUPLE_AND_REVERSE_CONNTRACK_ASSUMED',
                ]
            row.update(translation_status='CONDITIONAL_DNAT_CANDIDATE',
                       request_tuple=dict(source_ip=a['private_ip'],source_port=source_port,destination_ip=b['private_ip'],destination_port=port),
                       conditional_reply_tuple=dict(backend_source_ip=b['private_ip'],backend_source_port=port,
                         client_visible_source_ip=vip,client_visible_source_port=service_port,destination_ip=a['private_ip'],destination_port=source_port))
            if restriction := _service_port_restriction(configuration, service_port, port):
                row['reason'] = restriction
            else:
                leg=analyze_eks_pod_session(inventory_raw,eks_raw,policy_raw,source_namespace,source_pod,service_namespace,reg['pod_name'],source_port,port,
                    prefix_list_raw=prefix_list_raw,prefix_list_additional_times=additional_times)
                row['backend_check']=dict(leg,scope='COUNTERFACTUAL_DIRECT_BACKEND_LEG')
                if leg['request_status']=='BLOCKED' or leg['response_status']=='BLOCKED':
                    row.update(status='BACKEND_CONSTRAINT_BLOCK_CANDIDATE',reason='STATIC_BACKEND_LEG_BLOCKED')
                elif leg['request_status']==leg['response_status']=='CONDITIONAL_CANDIDATE':
                    row.update(status='BACKEND_PATH_CANDIDATE',reason='STATIC_BACKEND_LEG_CONDITIONAL')
                else: row['reason']='BACKEND_LEG_UNRESOLVED'
        out['branches'].append(row)
    statuses={x['status'] for x in out['branches']}
    translations = {row['translation_status'] for row in out['branches']}
    candidates = {'CONDITIONAL_DNAT_CANDIDATE', 'CONDITIONAL_HAIRPIN_DNAT_SNAT_CANDIDATE'}
    if not translations <= candidates:
        out['translation_status'] = 'PARTIAL_OR_UNCONFIRMED'
    elif len(translations) == 1:
        out['translation_status'] = translations.pop()
    else:
        out['translation_status'] = 'CONDITIONAL_DNAT_AND_HAIRPIN_CANDIDATES'
    if 'UNKNOWN' in statuses: out['backend_summary']='UNRESOLVED_BACKEND_PRESENT'
    elif statuses=={'BACKEND_PATH_CANDIDATE'}: out['backend_summary']='ALL_BACKEND_CHECKS_CONDITIONAL'
    elif statuses=={'BACKEND_CONSTRAINT_BLOCK_CANDIDATE'}: out['backend_summary']='ALL_BACKEND_CHECKS_BLOCKED'
    else: out['backend_summary']='MIXED_BACKEND_CHECKS'
    if 'UNKNOWN' in statuses: return unknown('ONE_OR_MORE_BACKENDS_UNRESOLVED')
    reason = 'CONDITIONAL_SERVICE_TRANSLATION_AND_BACKEND_CHECKS' if hairpin else 'CONDITIONAL_DNAT_AND_BACKEND_CHECKS'
    return dict(out,status='SERVICE_PATH_CONSTRAINTS_CANDIDATE',reason=reason)
