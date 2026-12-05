"""Correlate bounded, uploaded runtime claims with an existing static TCP trace."""

from datetime import datetime
from hashlib import sha256
from ipaddress import IPv4Address
import re

from backend.iac.plan_adapter import _read


FORMAT = 'cloudpath-runtime-path-evidence-v1'
MAX_CAPTURE_GAP_SECONDS = 300
CHECKS = ('dns','tls','source_firewall','destination_firewall','listener','application')
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.ASCII)


def _timestamp(value):
    if type(value) is not str or len(value)>40:
        raise ValueError('Runtime evidence requires a timestamp with timezone')
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError('Runtime evidence requires a timestamp with timezone')
    return parsed


def _hostname(value):
    return (type(value) is str and 0 < len(value) <= 253 and '.' in value
            and all(_LABEL.fullmatch(label) for label in value.split('.')))


def _ipv4(value):
    try:
        return type(value) is str and str(IPv4Address(value))==value
    except ValueError:
        return False


def _fields(row, keys):
    if type(row) is not dict or set(row)!=set(keys):
        raise ValueError('Invalid runtime path evidence fields')


def _result(status, reason, **details):
    return dict(status=status,reason=reason,evaluation_mode='INDEPENDENT_CHECK',**details)


def _dns(record, destination, gap):
    _fields(record, ('outcome','answers','ttl_seconds'))
    answers=record['answers']
    outcome=record['outcome']
    ttl=record['ttl_seconds']
    if (type(answers) is not list or len(answers)>32 or not all(_ipv4(a) for a in answers)
            or len(set(answers))!=len(answers) or type(ttl) is not int or not 0<=ttl<=86400
            or outcome not in ('RESOLVED','NXDOMAIN','NO_A_DATA','UNKNOWN')
            or bool(answers)!=(outcome=='RESOLVED')):
        raise ValueError('Invalid runtime DNS claim')
    if outcome=='UNKNOWN' or gap>ttl:
        return _result('UNKNOWN','RUNTIME_DNS_TTL_OR_OUTCOME_UNCONFIRMED')
    if outcome!='RESOLVED':
        return _result('REPORTED_ISSUE','RUNTIME_DNS_NO_IPV4_ANSWER')
    if destination not in answers:
        return _result('REPORTED_ISSUE','RUNTIME_DNS_DESTINATION_MISMATCH',answer_count=len(answers))
    return _result('REPORTED_MATCH','RUNTIME_DNS_DESTINATION_INCLUDED',answer_count=len(answers))


def _tls(record):
    _fields(record, ('outcome','version','certificate_verified'))
    outcome, version, verified = (record[k] for k in ('outcome','version','certificate_verified'))
    if (outcome not in ('HANDSHAKE','REJECTED','UNKNOWN') or type(verified) is not bool
            or (outcome=='HANDSHAKE' and version not in ('TLS1.2','TLS1.3'))
            or (outcome!='HANDSHAKE' and (version is not None or verified))):
        raise ValueError('Invalid runtime TLS claim')
    if outcome=='REJECTED':
        return _result('REPORTED_ISSUE','RUNTIME_TLS_REPORTED_REJECTION')
    if outcome!='HANDSHAKE' or not verified:
        return _result('UNKNOWN','RUNTIME_TLS_VERIFICATION_UNCONFIRMED')
    return _result('REPORTED_MATCH','RUNTIME_TLS_VERIFIED_HANDSHAKE_REPORTED',version=version)


def _local_claim(name, outcome):
    positive, negative = ('BOUND','ABSENT') if name=='listener' else ('ALLOWED','DENIED')
    if outcome not in (positive,negative,'UNKNOWN'):
        raise ValueError('Invalid runtime host claim')
    if outcome==positive:
        return _result('REPORTED_MATCH','RUNTIME_LISTENER_BOUND_REPORTED' if name=='listener' else 'RUNTIME_HOST_ALLOW_REPORTED')
    if outcome==negative:
        return _result('REPORTED_ISSUE','RUNTIME_LISTENER_ABSENT_REPORTED' if name=='listener' else 'RUNTIME_HOST_DENY_REPORTED')
    return _result('UNKNOWN','RUNTIME_HOST_CLAIM_UNCONFIRMED')


def _application(record):
    _fields(record, ('http_status',))
    code=record['http_status']
    if code is None:
        return _result('UNKNOWN','RUNTIME_HTTP_RESPONSE_UNCONFIRMED')
    if type(code) is not int or not 100<=code<=599:
        raise ValueError('Invalid runtime HTTP response claim')
    return _result('REPORTED_HTTP_RESPONSE','RUNTIME_HTTP_STATUS_REPORTED',http_status=code)


def correlate_runtime_path(raw, static):
    """Keep field validation, binding and diagnoses separate from connectivity."""
    if type(raw) is not bytes or not 0 < len(raw)<=8192:
        raise ValueError('Invalid runtime evidence file size')
    doc=_read(raw)
    _fields(doc, ('format','input_identity','collected_at','scenario','server_name','checks'))
    scope=doc['scenario']
    _fields(scope, ('source_ip','destination_ip','source_eni_id','destination_eni_id',
                    'source_port','destination_port','protocol'))
    if (doc['format']!=FORMAT or type(doc['input_identity']) is not str or len(doc['input_identity'])>96
            or not _hostname(doc['server_name']) or scope['protocol']!='tcp'
            or not all(_ipv4(scope[k]) for k in ('source_ip','destination_ip'))
            or not all(type(scope[k]) is int and 1<=scope[k]<=65535 for k in ('source_port','destination_port'))
            or not all(type(scope[k]) is str and re.fullmatch(r'eni-[0-9a-f]{8,17}',scope[k],re.ASCII)
                       for k in ('source_eni_id','destination_eni_id'))):
        raise ValueError('Invalid runtime evidence scope')
    checked=doc['checks']
    if type(checked) is not dict or not checked or set(checked)-set(CHECKS):
        raise ValueError('Invalid runtime evidence checks')
    gap=abs((_timestamp(doc['collected_at'])-_timestamp(static['collected_at'])).total_seconds())
    findings={}
    for key,value in checked.items():
        if key=='dns':
            findings[key]=_dns(value,scope['destination_ip'],gap)
        elif key=='tls':
            findings[key]=_tls(value)
        elif key=='application':
            findings[key]=_application(value)
        else:
            findings[key]=_local_claim(key,value)

    endpoints=static['evidence']['forwarding']['endpoints']
    bound=(doc['input_identity']==static['input_identity']
           and all(scope[k]==static['scenario'][k] for k in ('source_ip','destination_ip','source_port','destination_port','protocol'))
           and all(endpoints[k].get('status')=='ENDPOINT_CANDIDATE'
                   and endpoints[k].get('eni_id')==scope[k+'_eni_id'] for k in ('source','destination')))
    reason=None
    if not bound:
        reason='RUNTIME_PATH_BINDING_MISMATCH'
    elif gap>MAX_CAPTURE_GAP_SECONDS:
        reason='RUNTIME_PATH_CAPTURE_WINDOW_EXCEEDED'
    if reason:
        findings={key:_result('UNKNOWN',reason) for key in checked}

    return dict(schema='cloudpath-runtime-path-correlation-v1',input_sha256=sha256(raw).hexdigest(),
                status='UNKNOWN' if reason else 'MATCHED_RUNTIME_CLAIMS',
                reason=reason or 'RUNTIME_PATH_CLAIMS_BOUND',evidence_source='UPLOADED_RUNTIME_CLAIMS',
                scope='HISTORICAL_INDEPENDENT_CHECKS',live_observation=False,actual_connectivity='NOT_EVALUATED',
                checks=[{'check':key,**findings.get(key,_result('NOT_EVALUATED','RUNTIME_EVIDENCE_NOT_SUPPLIED'))}
                        for key in CHECKS])
