"""Compose grounded policy evidence for one locally correlated S3 request."""

from .s3_authorization_evidence import PRINCIPAL

_POLICY_LAYERS = ('identity', 'bucket', 'endpoint', 'boundary', 'session', 'scp', 'rcp')
_IDENTITY_LAYERS = {'identity', 'boundary', 'session'}
_PASSES = {'ALLOW_CANDIDATE', 'NOT_APPLICABLE'}


def request_authorization(result, *, cross_account_manifest):
    """Reuse existing verdicts. The selected path and actual API stay separate."""
    components = result['components']
    auth = components['cross_account'] or components['authorization']
    limits = components['limits']
    organization = components['organization']
    network = components['network']
    source = components.get('inventory_source_binding')
    identity = limits['identity']
    manifest_bound = result['evidence_status'] == 'ASSERTED_REQUEST_CORRELATED'
    request_bound = manifest_bound and network is not None and network['binding_status'] == 'CORRELATED_CANDIDATE'
    same_account = result['account_scope'] == 'SAME_ACCOUNT'
    scope_bound = same_account or cross_account_manifest
    arn = result['scenario']['principal_arn']
    supported_principal = PRINCIPAL.fullmatch(arn)[2] != 'role' or not arn.split(':role/', 1)[1].startswith('aws-service-role/')
    source_conflict = source is not None and source['status'] != 'ASSERTED_CONFIGURATION_CANDIDATE'
    path = network['network'] if network is not None else {}
    conditional = request_bound and not source_conflict and path.get('request_status') == 'CONDITIONAL_CANDIDATE'
    out = {
        'status': 'UNKNOWN',
        'reason': 'S3_REQUEST_POLICY_BINDING_UNCONFIRMED',
        'evaluation_mode': 'CONDITIONAL_CHECK' if conditional else 'INDEPENDENT_CHECK',
        'request_path_status': path.get('request_status', 'NOT_EVALUATED'),
        'grant_path': None,
        'deny_layers': [],
        'layers': {},
    }
    evidence = {**auth['layers'], **{k: limits[k] for k in ('boundary', 'session')},
                **{k: organization[k] for k in ('scp', 'rcp')}}
    for name in _POLICY_LAYERS:
        independent = evidence.get(name, {}).get('status', 'UNKNOWN')
        reason = None
        if not request_bound:
            reason = 'S3_REQUEST_POLICY_BINDING_UNCONFIRMED'
        elif not scope_bound or not supported_principal:
            reason = 'S3_REQUEST_POLICY_ACCOUNT_SCOPE_UNCONFIRMED'
        elif source_conflict:
            reason = 'S3_REQUEST_POLICY_IAM_SOURCE_UNCONFIRMED'
        elif name in _IDENTITY_LAYERS and identity['identity_status'] != 'CORRELATED_CANDIDATE':
            reason = 'S3_REQUEST_POLICY_IAM_ATTACHMENT_UNCONFIRMED'
        elif name == 'bucket' and components['acl']['ownership_status'] != 'BUCKET_ACCOUNT_OWNER_CANDIDATE':
            reason = 'S3_REQUEST_POLICY_BUCKET_SCOPE_UNCONFIRMED'
        elif independent == 'UNKNOWN':
            reason = 'S3_REQUEST_POLICY_LAYER_UNRESOLVED'
        status = independent if reason is None else 'UNKNOWN'
        out['layers'][name] = {
            'status': status,
            'reason': reason or 'S3_REQUEST_POLICY_LAYER_CORRELATED',
            'submitted_status': independent,
            'evaluation_mode': out['evaluation_mode'] if reason is None else 'INDEPENDENT_CHECK',
        }
        if status == 'EXPLICIT_DENY':
            out['deny_layers'].append(name)
    if not request_bound:
        return out
    if not scope_bound or not supported_principal:
        return out | {'reason': 'S3_REQUEST_POLICY_ACCOUNT_SCOPE_UNCONFIRMED'}
    if source_conflict:
        return out | {'reason': 'S3_REQUEST_POLICY_IAM_SOURCE_UNCONFIRMED'}
    statuses = {k: row['status'] for k, row in out['layers'].items()}
    if out['deny_layers']:
        return out | {'status': 'S3_REQUEST_EXPLICIT_DENY_CANDIDATE', 'reason': 'S3_REQUEST_MATCHING_CORRELATED_DENY'}
    if statuses['endpoint'] == 'NO_MATCHING_ALLOW':
        return out | {'status': 'S3_REQUEST_ENDPOINT_NO_ALLOW_CANDIDATE', 'reason': 'S3_REQUEST_CORRELATED_ENDPOINT_NO_ALLOW'}
    if result['integrated_status'] == 'CONDITIONAL_ACCESS_CANDIDATE':
        return out | {'status': 'S3_REQUEST_GRANT_CANDIDATE', 'reason': 'S3_REQUEST_CORRELATED_GRANT',
                      'grant_path': result['grant_path']}
    # Absence is limited to the existing same-account supported direct paths.
    # Evidence for all other modeled restrictions must already be resolved.
    resource = components['resource_grant']
    if (same_account and resource and resource['status'] == 'NO_DIRECT_GRANT_CANDIDATE'
            and set(result['unresolved']) == {'DIRECT_IDENTITY_GRANT_OR_LIMITS'}
            and limits['identity_grant_status'] == 'IDENTITY_GRANT_BLOCKED_CANDIDATE'
            and statuses['identity'] == statuses['bucket'] == 'NO_MATCHING_ALLOW'
            and statuses['endpoint'] == 'ALLOW_CANDIDATE'
            and all(statuses[k] in _PASSES for k in ('boundary', 'session', 'scp', 'rcp'))):
        return out | {'status': 'S3_REQUEST_NO_SUPPORTED_GRANT_CANDIDATE', 'reason': 'S3_REQUEST_CORRELATED_DIRECT_GRANTS_ABSENT'}
    return out | {'reason': 'S3_REQUEST_POLICY_CONSTRAINTS_UNRESOLVED'}
