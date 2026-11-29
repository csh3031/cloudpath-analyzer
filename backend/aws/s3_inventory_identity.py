"""G3e.5: asserted registered identity, not an authenticated runtime credential."""
import json
from collections import Counter
from .iam_inventory import register_iam_inventory, _canonical
from .iam_relationships import inspect_iam_relationships
from .peering_evidence import _timestamp
from .s3_authorization_evidence import PRINCIPAL

SCHEMA = 'cloudpath-s3-inventory-identity-v1'


def correlate_inventory_identity(auth_raw, auth, e, result, *, cross_account):
    def stop(reason): return result | {'reason': reason}
    fields = {'schema','authorization_input_identity','request_at','started_at','collected_at',
              'principal_before','inventory','relationships','overlay','selection'}
    if set(e) != fields: raise ValueError('Invalid inventory identity fields')
    def enc(x): return _canonical(x).encode()
    inv, rel = e['inventory'], e['relationships']
    ov = e['overlay']
    base, relations, overlay = enc(inv), enc(rel), None if ov is None else enc(ov)
    model = register_iam_inventory(base, overlay)
    result['inventory_context'] = {'base_identity':model['base_identity'], 'overlay_identity':model['overlay_identity'],
                                  'base_layer':model['base_layer'], 'effective_mode':model['effective_mode'],
                                  'selection':e['selection'], 'boundary_policy':None}
    result['limitations'] = ['Normalized inventory and relationship assertions, not repeated IAM observations or runtime credential proof.',
                             'What-if and planned results are hypothetical; no AWS mutation or API proof.']
    req = auth['scenario']; arn = req['principal_arn']; account, kind = PRINCIPAL.fullmatch(arn).groups()
    if e['authorization_input_identity'] != auth['input_identity']: return stop('IAM_AUTHORIZATION_IDENTITY_MISMATCH')
    if account != model['account_id'] or (not cross_account and account != req['bucket_account']): return stop('IAM_PRINCIPAL_SCOPE_MISMATCH')
    if kind == 'role' and arn.split(':role/',1)[1].startswith('aws-service-role/'): return stop('SERVICE_LINKED_ROLE_SCOPE_UNSUPPORTED')
    start,end,t = (_timestamp(e[k]) for k in ('started_at','collected_at','request_at'))
    times = [_timestamp(model['base_registered_at']),_timestamp(rel['registered_at'])]
    if ov is not None: times.append(_timestamp(model['overlay_registered_at']))
    if not (start <= min(times) <= max(times) <= end <= t and (t-start).total_seconds() <= 300): return stop('IAM_INVENTORY_TIME_SCOPE_UNCONFIRMED')
    if ov is not None and not times[0] <= times[2] <= times[1]: return stop('IAM_OVERLAY_TIME_SCOPE_UNCONFIRMED')
    if ov is None and times[1] < times[0]: return stop('IAM_RELATIONSHIP_TIME_SCOPE_UNCONFIRMED')
    if model['issues']: return stop('IAM_INVENTORY_UNRESOLVED')
    sel=e['selection']
    if not isinstance(sel,dict): raise ValueError('Invalid inventory identity selection')
    if set(sel)=={'user_arn'} and kind=='user':
        r=inspect_iam_relationships(base,relations,user_arn=sel['user_arn'],overlay_raw=overlay)
    elif set(sel)=={'service','workload_ref'} and kind=='role':
        r=inspect_iam_relationships(base,relations,workload=(sel['service'],sel['workload_ref']),overlay_raw=overlay)
    else: return stop('IAM_SELECTION_SCOPE_MISMATCH')
    result['inventory_context']['relationship']=r
    if r['relationship_status']!='CONFIGURATION_CANDIDATE' or r['principal_candidates']!=[arn]: return stop('IAM_RELATIONSHIP_UNCORRELATED')
    records=model['effective']; ids={x['record']['arn']:x['record'] for x in records['identities']}
    policies={x['record']['ref']:x['record'] for x in records['policies']}
    boundaries=r['boundary_candidates']
    if len(boundaries)>1: return stop('IAM_BOUNDARY_AMBIGUOUS')
    bp=policies[boundaries[0]['policy_ref']] if boundaries else None
    expected={'arn':arn,'unique_id':ids[arn]['unique_id'],'permissions_boundary_arn':None if bp is None else bp['ref']}
    if e['principal_before']!=expected: return stop('IAM_INVENTORY_PRINCIPAL_OR_BOUNDARY_MISMATCH')
    result['inventory_context']['boundary_policy']=bp
    pending=[(_canonical(policies[x['policy_ref']]['document']),x) for x in r['policy_candidates']]
    submitted=json.loads(auth_raw)['policies']['identity']
    if Counter(x[0] for x in pending)!=Counter(map(_canonical,submitted)): return stop('IAM_IDENTITY_POLICY_CONTENT_MISMATCH')
    if not json.loads(auth_raw)['complete']['identity']: return stop('IAM_AUTHORIZATION_IDENTITY_INCOMPLETE')
    for i,doc in enumerate(submitted):
        pos=next(j for j,(v,_) in enumerate(pending) if v==_canonical(doc))
        _,ref=pending.pop(pos)
        result['attachments'].append(ref | {'document_index':i})
    result['identity_status']='CORRELATED_CANDIDATE'
    return stop('IAM_ASSERTED_INVENTORY_CORRELATED')


def match_workload_source(context, net):
    """Match asserted workload selector to recomputed network evidence, not credentials."""
    sel=context['selection']
    if 'user_arn' in sel: return True  # user request is hypothetical, not a workload credential claim
    if not net or net['binding_status']!='CORRELATED_CANDIDATE': return False
    n=net['network']; source=n['source_endpoint']; service=sel['service']
    if n['scenario']['source_kind']!=service.lower(): return False
    if service=='EC2' and source['status']=='ENDPOINT_CANDIDATE': ref=source['instance_id']
    elif service=='ECS' and source['status']=='TASK_ENDPOINT_CANDIDATE': ref=source['task_id']
    elif service=='EKS' and source['status']=='POD_ENDPOINT_CANDIDATE':
        ref='/'.join((source['cluster']['name'],source['namespace'],source['pod_name'],source['pod']['uid']))
    else: return False
    return sel['workload_ref']==ref
