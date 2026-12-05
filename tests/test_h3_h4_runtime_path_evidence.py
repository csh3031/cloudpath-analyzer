from copy import deepcopy
from hashlib import sha256
import json

import pytest

from backend.aws.runtime_path_evidence import FORMAT, correlate_runtime_path
from backend.aws.session_evidence import analyze_observed_session
from backend.iac.path_workspace import analyze_workspace
from scripts.serve_cloudpath import load_web_app
from test_aws_policy_evidence import setup
from test_aws_inventory import raw
from test_h3_h4_workspace import file_entry, input_body

SOURCE, DESTINATION = '10.0.1.10','10.0.2.10'
SOURCE_PORT, DESTINATION_PORT = 50000, 443


def inventory():
    return raw(setup())


def static_trace(raw):
    return analyze_observed_session(raw,SOURCE,DESTINATION,SOURCE_PORT,DESTINATION_PORT)


def encode(doc):
    return json.dumps(doc).encode()


def claim(trace):
    ends=trace['evidence']['forwarding']['endpoints']
    return dict(format=FORMAT,input_identity=trace['input_identity'],collected_at=trace['collected_at'],
                scenario={k:trace['scenario'][k] for k in ('source_ip','destination_ip','source_port','destination_port','protocol')}
                         | {f'{k}_eni_id':v['eni_id'] for k,v in ends.items()},
                server_name='service.demo.internal',
                checks=dict(dns=dict(outcome='RESOLVED',answers=[DESTINATION],ttl_seconds=60),
                            tls=dict(outcome='HANDSHAKE',version='TLS1.3',certificate_verified=True),
                            source_firewall='ALLOWED',destination_firewall='ALLOWED',listener='BOUND',
                            application=dict(http_status=503)))


@pytest.fixture
def static():
    return static_trace(inventory())


def by_check(result,key):
    return next(row for row in result['checks'] if row['check']==key)


def test_claims_are_bound_without_changing_any_static_result(static):
    document=claim(static)
    before_doc,before_result=deepcopy(document),deepcopy(static)
    raw=encode(document)
    result=correlate_runtime_path(raw,static)
    assert (document,static)==(before_doc,before_result)
    assert result['status']=='MATCHED_RUNTIME_CLAIMS'
    assert result['input_sha256']==sha256(raw).hexdigest()
    assert result['actual_connectivity']=='NOT_EVALUATED' and result['live_observation'] is False
    assert set(row['evaluation_mode'] for row in result['checks'])=={'INDEPENDENT_CHECK'}
    assert by_check(result,'dns')['status']=='REPORTED_MATCH'
    assert by_check(result,'tls')['version']=='TLS1.3'
    assert by_check(result,'application')['http_status']==503
    assert 'service.demo.internal' not in repr(result)
    assert not any(key in result for key in ('scenario','server_name','checks_input'))


@pytest.mark.parametrize(('key','value'), [
    ('input_identity','different'),('source_eni_id','eni-aaaaaaaa'),('destination_eni_id','eni-aaaaaaaa'),
    ('source_ip','10.0.1.11'),('destination_ip','10.0.2.11'),('destination_port',444),('source_port',50001),
])
def test_only_exact_binding_emits_claim_results(static,key,value):
    document=claim(static)
    target=document if key=='input_identity' else document['scenario']
    target[key]=value
    result=correlate_runtime_path(encode(document),static)
    assert result['status']=='UNKNOWN' and result['reason']=='RUNTIME_PATH_BINDING_MISMATCH'
    assert {r['status'] for r in result['checks']}=={'UNKNOWN'}
    assert 'http_status' not in by_check(result,'application')


def test_capture_window_and_dns_ttl_are_independent(static):
    from datetime import datetime,timedelta
    document=claim(static)
    base=datetime.fromisoformat(document['collected_at'])
    document['collected_at']=(base+timedelta(seconds=60)).isoformat()
    assert by_check(correlate_runtime_path(encode(document),static),'dns')['status']=='REPORTED_MATCH'
    document['collected_at']=(base+timedelta(seconds=61)).isoformat()
    result=correlate_runtime_path(encode(document),static)
    assert by_check(result,'dns')['status']=='UNKNOWN' and by_check(result,'tls')['status']=='REPORTED_MATCH'
    document['collected_at']=(base+timedelta(seconds=301)).isoformat()
    assert correlate_runtime_path(encode(document),static)['reason']=='RUNTIME_PATH_CAPTURE_WINDOW_EXCEEDED'


@pytest.mark.parametrize(('check','value','status','reason'),[
    ('dns',dict(outcome='NXDOMAIN',answers=[],ttl_seconds=20),'REPORTED_ISSUE','RUNTIME_DNS_NO_IPV4_ANSWER'),
    ('dns',dict(outcome='RESOLVED',answers=['10.0.2.33'],ttl_seconds=20),'REPORTED_ISSUE','RUNTIME_DNS_DESTINATION_MISMATCH'),
    ('dns',dict(outcome='RESOLVED',answers=['10.0.2.33',DESTINATION],ttl_seconds=20),'REPORTED_MATCH','RUNTIME_DNS_DESTINATION_INCLUDED'),
    ('tls',dict(outcome='REJECTED',version=None,certificate_verified=False),'REPORTED_ISSUE','RUNTIME_TLS_REPORTED_REJECTION'),
    ('tls',dict(outcome='HANDSHAKE',version='TLS1.2',certificate_verified=False),'UNKNOWN','RUNTIME_TLS_VERIFICATION_UNCONFIRMED'),
    ('source_firewall','DENIED','REPORTED_ISSUE','RUNTIME_HOST_DENY_REPORTED'),
    ('destination_firewall','DENIED','REPORTED_ISSUE','RUNTIME_HOST_DENY_REPORTED'),
    ('listener','ABSENT','REPORTED_ISSUE','RUNTIME_LISTENER_ABSENT_REPORTED'),
    ('application',dict(http_status=None),'UNKNOWN','RUNTIME_HTTP_RESPONSE_UNCONFIRMED'),
])
def test_positive_negative_and_unknown_are_separate(static,check,value,status,reason):
    doc=claim(static)
    doc['checks']={check:value}
    result=correlate_runtime_path(encode(doc),static)
    one=by_check(result,check)
    assert (one['status'],one['reason'])==(status,reason)
    assert all(r['status']=='NOT_EVALUATED' for r in result['checks'] if r['check']!=check)


@pytest.mark.parametrize('bad',['duplicate','bad_ip','bool_port','bad_time','url','extra_data','bad_tls','bad_http','empty_checks'])
def test_wrong_shape_is_not_echoed(static,bad):
    doc=claim(static)
    if bad=='duplicate':
        raw=encode(doc).replace(b'"checks":',b'"checks": {}, "checks":',1)
    else:
        if bad=='bad_ip':
            doc['checks']['dns']['answers']=['2001:db8::1']
        elif bad=='bool_port':
            doc['scenario']['source_port']=True
        elif bad=='bad_time':
            doc['collected_at']='2026-12-05T10:00:00'
        elif bad=='url':
            doc['server_name']='https://service.demo.internal'
        elif bad=='extra_data':
            doc['checks']['tls']['certificate']='private-payload'
        elif bad=='bad_tls':
            doc['checks']['tls']['version']='TLS1.0'
        elif bad=='bad_http':
            doc['checks']['application']['http_status']=6
        elif bad=='empty_checks':
            doc['checks']={}
        raw=encode(doc)
    with pytest.raises(ValueError):
        correlate_runtime_path(raw,static)


def test_workspace_keeps_original_result_and_binds_replay():
    inv=inventory()
    app=load_web_app([file_entry('inventory.json',inv)])
    fields=dict(protocol='tcp',source_port=SOURCE_PORT,destination_port=DESTINATION_PORT)
    for key,ip in (('source',SOURCE),('destination',DESTINATION)):
        fields[key]=next(i for i,row in enumerate(app.endpoints) if row['ip']==ip)
    original=analyze_workspace(app,input_body(app,'aws_direct',fields))
    doc=claim(original['result'])
    doc['checks']['listener']='ABSENT'
    raw=encode(doc)
    files={'runtime_evidence':file_entry('claims.json',raw)}
    body=input_body(app,'aws_direct',fields,files)
    result=analyze_workspace(app,body)
    assert result['view']==original['view']
    assert {k:v for k,v in result['result'].items() if k!='runtime_evidence'}==original['result']
    assert result['scenario']['evidence_sha256']=={'runtime_evidence':sha256(raw).hexdigest()}
    changed={'runtime_evidence':file_entry('claims.json',raw+b'\n')}
    with pytest.raises(ValueError,match='지문'):
        analyze_workspace(app,{**body,'files':changed,'replay_evidence':result['scenario']['evidence_sha256']})
