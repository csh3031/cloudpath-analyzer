"""Verify a one-use local issuer exchange and an in-memory synthetic STS signature.

The trusted launcher passes a connected Unix stream. This preflight accepts
fixture credentials and returns a time window. It has no network sender,
provider discovery, renewal path, credential file or raw signature output.
"""
from datetime import datetime, timezone
import json
import re
import secrets
import selectors

from scripts import collector_approval_authority as authority
from scripts import collector_runtime_pilot as pilot
from scripts import collector_sdk_fixture as sdk
from scripts.collector_mock_process import _unique
from scripts.collector_plan import PlanError, _match, _require, _shape

SCHEMA = 'cloudpath-collector-local-session-fixture-v1'
FRAME_LIMIT = 4096
SESSION_FIELDS = frozenset(('Version','AccessKeyId','SecretAccessKey','SessionToken','Expiration'))


def _session_expiry(value):
    _require(_match(value,r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'),
             'LOCAL_SESSION_EXPIRATION')
    try:
        return int(datetime.fromisoformat(value).timestamp())
    except (ValueError,OverflowError):
        raise PlanError('LOCAL_SESSION_EXPIRATION') from None


def _check_signature(endpoint, region, session):
    try:
        import botocore
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.credentials import Credentials

        _require(botocore.__version__ == sdk.SDK_VERSION, 'SIGNING_SDK_VERSION')
        credentials = Credentials(session['AccessKeyId'],session['SecretAccessKey'],session['SessionToken'])
        timestamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        data = b'Action=GetCallerIdentity&Version=2011-06-15'
        request = AWSRequest(method='POST',url=endpoint+'/',data=data,headers={
            'Content-Type':'application/x-www-form-urlencoded; charset=utf-8',
            'Host':endpoint.removeprefix('https://'),'X-Amz-Date':timestamp,
            'X-Amz-Security-Token':session['SessionToken'],
        })
        request.context['timestamp'] = timestamp
        signer = SigV4Auth(credentials,'sts',region)
        to_sign = signer.string_to_sign(request,signer.canonical_request(request))
        signature = signer.signature(to_sign,request)
        _require(re.fullmatch(r'[0-9a-f]{64}',signature) is not None,'LOCAL_SESSION_SIGNATURE')
    except PlanError:
        raise
    except Exception:
        raise PlanError('LOCAL_SESSION_SIGNATURE_FAILED') from None


def check_issuer(conn, review, identity_scope, endpoint, window, deadline):
    """The caller checks the kernel peer and consumes the approval first."""
    challenge = {'schema':SCHEMA,'approval_sha256':review.digest,'identity_scope_sha256':identity_scope,
                 'lease_id':review.lease['lease_id'],'nonce':secrets.token_hex(16)}
    conn.setblocking(False)
    with selectors.DefaultSelector() as selector:
        selector.register(conn,selectors.EVENT_WRITE)
        pilot._send_frame(conn,selector,authority.canonical(challenge),window,deadline)
        raw = pilot._read_frame(conn,selector,window,deadline,minimum=1,maximum=FRAME_LIMIT)
    try:
        grant = json.loads(raw.decode('ascii'),object_pairs_hook=_unique)
        _shape(grant,challenge.keys()|{'session'},'LOCAL_SESSION_GRANT_SHAPE')
        _require(authority.canonical(grant)==raw,'LOCAL_SESSION_GRANT_ENCODING')
    except PlanError:
        raise
    except (ValueError,RecursionError):
        raise PlanError('LOCAL_SESSION_GRANT_ENCODING') from None
    _require(all(grant[key]==value for key,value in challenge.items()),'LOCAL_SESSION_GRANT_SCOPE')
    session = grant['session']
    _shape(session,SESSION_FIELDS,'LOCAL_SESSION_FIELDS')
    _require(type(session['Version']) is int and session['Version']==1
             and _match(session['AccessKeyId'],r'SYNTHETIC-[a-f0-9]{20}')
             and _match(session['SecretAccessKey'],r'synthetic-key-[a-f0-9]{64}')
             and _match(session['SessionToken'],r'synthetic-token-[a-f0-9]{64}'),
             'LOCAL_SESSION_FIXTURE_ONLY')
    effective_expiry = min(window.expires,_session_expiry(session['Expiration']))
    active = pilot._Window({'issued_at':window.issued,'expires_at':effective_expiry},window.cancelled)
    active.deadline = min(active.deadline,window.deadline)
    active.wait(deadline)
    _check_signature(endpoint,review.plan['region'],session)
    active.wait(deadline)
    return active
