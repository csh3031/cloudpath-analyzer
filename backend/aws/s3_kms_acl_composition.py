"""G3e.4: compose a bounded KMS decrypt and ACL read profile.
Only invoked after the unified manifest is correlated. Reuse validated S3
sidecars; never treat S3 action allows as KMS action allows.
"""
import json
from .s3_authorization_evidence import PRINCIPAL
from .s3_kms_evidence import KEY, _layer as kms_layer
from .iam_organization_limits import _evaluate

PASS = ('ALLOW_CANDIDATE', 'NOT_APPLICABLE')
ACL_KNOWN = ('ACL_DISABLED_CANDIDATE', 'ACCOUNT_READ_GRANT_CANDIDATE',
             'NO_MATCHING_ACCOUNT_READ_GRANT_CANDIDATE')


def evaluate_acl_scope(owner):
    """ACL cannot replace the requesting account's IAM permission."""
    status = owner['acl_status']
    owned = owner['ownership_status'] == 'BUCKET_ACCOUNT_OWNER_CANDIDATE'
    return dict(ownership_ok=owned and status in ACL_KNOWN,
                account_grant=owned and status == 'ACCOUNT_READ_GRANT_CANDIDATE',
                public_access_ok=owner['public_access_status'] == 'NO_RESTRICT_PUBLIC_BUCKETS_BLOCK_CANDIDATE')


def evaluate_kms_composition(authorization, encryption, limits_raw, organization_raw,
                             resource_organization_raw, kms, limits, organization):
    result = dict(status='UNKNOWN', reason='KMS_PROFILE_UNCONFIRMED', layers={},
                  api_status='UNKNOWN', live_observation=False)
    def out(status, reason): return result | dict(status=status, reason=reason)
    if kms['kms_status'] in ('NOT_REQUIRED_CANDIDATE', 'NOT_APPLICABLE'):
        return out('NOT_REQUIRED_CANDIDATE', 'NO_KMS_DECRYPT_REQUIREMENT')
    if kms['kms_status'] != 'POLICY_PATH_ALLOW_CANDIDATE':
        return out('UNKNOWN', 'KMS_POLICY_PATH_NOT_CONFIRMED')
    req = kms['scenario']; account, kind = PRINCIPAL.fullmatch(req['principal_arn']).groups()
    key = kms['key_arn']; match = KEY.fullmatch(key)
    e = json.loads(encryption)
    # Reuse only the bucket owner's organization evidence for the key. A third
    # key account needs separate provenance. Bucket Key caching is not composed.
    if (not match or match[2] != req['bucket_account'] or e['object']['bucket_key_enabled']
            or (kind == 'role' and req['principal_arn'].split(':role/',1)[1].startswith('aws-service-role/'))):
        return out('UNKNOWN', 'KMS_KEY_OWNER_OR_CACHE_SCOPE_UNSUPPORTED')
    if limits['identity']['identity_status'] != 'CORRELATED_CANDIDATE' or any(limits[k]['status'] == 'UNKNOWN' for k in ('boundary','session')):
        return out('UNKNOWN', 'KMS_IDENTITY_OR_LIMIT_BINDING_UNCONFIRMED')
    if organization['organization_status'] != 'ORGANIZATION_PASS_CANDIDATE':
        return out('UNKNOWN', 'KMS_ORGANIZATION_BINDING_UNCONFIRMED')
    # Require a direct identity allow even for same-account key grants. This
    # deliberately excludes resource-only KMS grant exceptions.
    if kms['layers']['identity']['status'] != 'ALLOW_CANDIDATE':
        return out('UNKNOWN', 'KMS_DIRECT_IDENTITY_ALLOW_REQUIRED')
    context = {'kms:ViaService':f's3.{match[1]}.amazonaws.com', 'kms:CallerAccount':account,
               'kms:EncryptionContext:aws:s3:arn':kms['encryption_context']}
    lim = json.loads(limits_raw)
    for name in ('boundary','session'):
        if limits[name]['status'] == 'NOT_APPLICABLE':
            result['layers'][name] = dict(status='NOT_APPLICABLE', reason='ASSERTED_ABSENT')
            continue
        row = lim[name]
        if name == 'boundary': docs = [row['policy']['document']]
        else: docs = ([row['inline_document']] if row['inline_document'] is not None else []) + [x['document'] for x in row['managed_policies']]
        # Same documents and verified attachment/version; new action and context.
        result['layers'][name] = kms_layer(docs, True, req['principal_arn'], key, context, False)
    kreq = req | dict(action='kms:Decrypt', resource=key)
    # Never propagate S3 VPC endpoint/transport conditions into KMS requests.
    org_context = {'aws:principalarn':req['principal_arn'], 'aws:principalaccount':account}
    a = json.loads(authorization)
    for name, raw in [('scp',organization_raw), ('rcp',organization_raw if account == match[2] else resource_organization_raw)]:
        if raw is None: return out('UNKNOWN','KMS_ORGANIZATION_EVIDENCE_MISSING')
        result['layers'][name] = _evaluate(json.loads(raw),name.upper(),kreq,org_context,a['assertions']['no_scp_rcp'])
    statuses = [x['status'] for x in result['layers'].values()]
    if 'EXPLICIT_DENY' in statuses: return out('EXPLICIT_DENY_CANDIDATE','KMS_MATCHING_GUARDRAIL_DENY')
    if 'UNKNOWN' in statuses: return out('UNKNOWN','KMS_GUARDRAIL_UNCONFIRMED')
    if 'NO_MATCHING_ALLOW' in statuses: return out('POLICY_PATH_BLOCKED_CANDIDATE','KMS_GUARDRAIL_NO_ALLOW')
    if all(s in PASS for s in statuses): return out('DECRYPT_ACCESS_CANDIDATE','KMS_POLICY_AND_GUARDRAILS_ALLOW')
    return out('UNKNOWN','KMS_GUARDRAIL_UNCONFIRMED')
