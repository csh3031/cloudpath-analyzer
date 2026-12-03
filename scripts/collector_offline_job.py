"""Bind an existing synthetic collection chain to the offline authority.
No AWS adapter, credential material, network dispatch, or production admission.
Operator and worker independently review the same fixture; only the existing
broker's Linux peer-UID boundary can consume a request. A local review is not
an approval. Private output bytes are not returned or persisted here.
"""
import hashlib
import json
from scripts import collector_approval_authority as authority
from scripts import collector_session_contract as session
from scripts.collector_plan import _require, _shape, validate_plan, PlanError
from scripts.collector_mock_bound_handoff import _prepare

FIELDS = frozenset(('plan','receipt','identity','start','role','policy',
                    'confirmed_digest','caller','fixtures','transport_confirmed_digest',
                    'intents','lease','session_confirmed_digest','uses'))


def review(job):
    """Review exact bounded synthetic inputs and bind the resulting artifact.

    Full SHA-256 job ID covers the validated input, raw page bytes (by digest),
    and exact deterministic private result. This is intentionally not a live
    approval, export, authenticated provenance or production collection.
    """
    _shape(job, FIELDS, 'BOUND_JOB_SHAPE')
    checked = session.review(**job)
    _require(checked['status'] == 'SYNTHETIC_SESSION_CHAIN_CONSISTENT',
             'BOUND_JOB_INCOMPLETE')
    p = validate_plan(job['plan'])
    pages = {op: [{k: page[k] for k in ('outcome','elapsed_ms','cancelled','raw')}
                  for page in entries] for op, entries in job['fixtures'].items()}
    audit, private = _prepare(p, job['receipt'], job['identity'], job['start'], pages)
    # Only after bounded validation: exact raw-byte hashes, no raw payload in ID.
    encoded = {k: v for k,v in job.items() if k != 'fixtures'}
    encoded['fixtures'] = {op: [{**{k:v for k,v in page.items() if k != 'raw'},
                                  'raw_sha256': None if page['raw'] is None else hashlib.sha256(page['raw']).hexdigest()}
                                 for page in entries] for op, entries in job['fixtures'].items()}
    material = {'schema':'cloudpath-offline-bound-job-v1','inputs':encoded,
                'private_sha256':hashlib.sha256(private).hexdigest(), 'audit':audit}
    try:
        digest = hashlib.sha256(json.dumps(material, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()
    except (TypeError,ValueError,OverflowError,RecursionError):
        raise PlanError('BOUND_JOB_ENCODING') from None
    return {'schema':'cloudpath-offline-job-review-v1', 'status':'OFFLINE_JOB_REVIEWED_NOT_APPROVED',
            'job_sha256':digest, 'reviewed_attempts':checked['reviewed_attempts'],
            'completed_operations':checked['completed_operations'], 'actual_dispatch':False,
            'live_admission':'DENIED','production_deployment':'NOT_PERFORMED',
            'release_approval':'PENDING'}


def approval_request(action, job, confirmed_job):
    """Return a broker request, never a grant. Each role must use trusted broker.
    No callback, UID parameter, network or runtime admission from this interface.
    """
    _require(type(action) is str and action in authority.ACTIONS,'BOUND_JOB_ACTION')
    result = review(job)
    _require(type(confirmed_job) is str and confirmed_job == result['job_sha256'],
             'BOUND_JOB_CHANGED')
    return authority.request_bytes(action, result['job_sha256'])
