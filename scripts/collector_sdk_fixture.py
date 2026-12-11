"""Offline SDK codec and Unix fixture peer for the independent Collector.

Only the verified EC2 model, SDK serializers and parsers are loaded. The
adapter consumes local XML fixtures, with no credential or HTTP client path.
"""
from datetime import datetime
from hashlib import sha256
import gzip
import json
import os
from pathlib import Path
import re
import selectors
import socket
from xml.etree import ElementTree

from backend.aws.snapshot import OPERATIONS
from scripts import collector_approval_authority as authority
from scripts import collector_offline_execution as execution
from scripts import collector_runtime_pilot as pilot
from scripts import collector_transport_contract as transport
from scripts.collector_mock_pipeline import MAX_FIXTURE_BYTES, MAX_FIXTURE_PAGES
from scripts.collector_mock_process import _unique
from scripts.collector_mock_projection import MAX_BYTES, project_mock_page
from scripts.collector_plan import PlanError, _require, _shape
from scripts.collector_request_contract import _check_request

SDK_VERSION = '1.43.18'
EC2_API_VERSION = '2016-11-15'
EC2_MODEL_GZIP_SHA256 = '04f38e10d8b80a09d61e06d106490dfac4b821829830a086b09a6efe3bd26da3'
EC2_XML_NAMESPACES = {f'http://ec2.amazonaws.com/doc/{EC2_API_VERSION}{suffix}' for suffix in ('','/')}
REQUEST_LIMIT = 16384
RESPONSE_ERRORS = frozenset(('SDK_QUERY_DENIED', 'SDK_QUERY_FAILED'))
_FRAME_FIELDS = frozenset(('schema', 'approval_sha256', 'attempt', 'request'))


def _bounded_token(value):
    return type(value) is str and len(value) <= 4096 and re.fullmatch(r'[!-~]+', value) is not None


def _datetime_json(value):
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError('SDK_JSON_VALUE')


class SdkModelCodec:
    """One pinned SDK serializer/parser pair, created without a client or session."""
    def __init__(self):
        try:
            import botocore
            from botocore.model import ServiceModel
            from botocore.parsers import create_parser
            from botocore.serialize import create_serializer

            _require(botocore.__version__ == SDK_VERSION, 'SDK_VERSION_MISMATCH')
            path = Path(botocore.__file__).resolve().parent / 'data' / 'ec2' / EC2_API_VERSION / 'service-2.json.gz'
            with path.open('rb') as stream:
                compact = stream.read(600_001)
            _require(sha256(compact).hexdigest() == EC2_MODEL_GZIP_SHA256, 'SDK_MODEL_MISMATCH')
            self._model = ServiceModel(json.loads(gzip.decompress(compact)), 'ec2')
            self._serialize = create_serializer('ec2', include_validation=True).serialize_to_request
            self._parse = create_parser('ec2').parse
        except PlanError:
            raise
        except Exception:
            raise PlanError('SDK_MODEL_UNAVAILABLE') from None

    def request(self, plan, operation, request, continuation):
        """Construct the private wire intent, independently checking the emitted fields."""
        _require(operation in plan['operations'] and operation in OPERATIONS, 'SDK_OPERATION')
        if continuation is not None:
            _require(_bounded_token(continuation), 'SDK_CONTINUATION')
        _check_request(plan, operation, request, continuation)
        intent = transport.expected_transport(plan)
        action = ''.join(word.title() for word in operation.split('-'))
        parameter = 'Filter' if operation == 'describe-nat-gateways' else 'Filters'
        params = {parameter:[{'Name':OPERATIONS[operation][1], 'Values':[plan['vpc_id']]}]}
        expected = {'Action':action, 'Version':EC2_API_VERSION, 'Filter.1.Name':OPERATIONS[operation][1],
                    'Filter.1.Value.1':plan['vpc_id']}
        if continuation is not None:
            params['NextToken'] = continuation
            expected['NextToken'] = continuation
        try:
            serialized = self._serialize(params,self._model.operation_model(action))
            _require((serialized['method'],serialized['url_path'],serialized['query_string']) == ('POST','/','')
                     and serialized['body'] == expected, 'SDK_WIRE_SCOPE')
        except PlanError:
            raise
        except Exception:
            raise PlanError('SDK_SERIALIZATION_FAILED') from None
        return {'endpoint':intent['endpoint'], 'method':'POST', 'operation':action, 'form':expected}

    def response(self, plan, operation, status, body):
        """Parse one bounded EC2 fixture into the existing private projection."""
        _require(type(status) is int and type(operation) is str and operation in plan['operations']
                 and operation in OPERATIONS, 'SDK_RESPONSE_SCOPE')
        if status in (401,403):
            raise PlanError('SDK_QUERY_DENIED')
        _require(status==200, 'SDK_QUERY_FAILED')
        _require(type(body) is bytes and 0 < len(body) <= MAX_BYTES, 'SDK_RESPONSE_SIZE')
        action = ''.join(word.title() for word in operation.split('-'))
        group = OPERATIONS[operation][0]
        _require(b'\x00' not in body and b'<!' not in body, 'SDK_XML_MARKUP')
        try:
            decoded = body.decode('utf-8')
            xml = ElementTree.fromstring(decoded)
            _require(xml.tag in {'{'+ns+'}'+action+'Response' for ns in EC2_XML_NAMESPACES},
                     'SDK_XML_ROOT')
            parsed = self._parse({'status_code':200,'headers':{},'body':body},
                                 self._model.operation_model(action).output_shape)
            _require(type(parsed) is dict and group in parsed, 'SDK_RESPONSE_GROUP')
            filtered = {group:parsed[group]}
            if 'NextToken' in parsed:
                token = parsed['NextToken']
                _require(_bounded_token(token), 'SDK_CONTINUATION')
                filtered['NextToken'] = token
            encoded = json.dumps(filtered,ensure_ascii=True,allow_nan=False,default=_datetime_json).encode('ascii')
        except PlanError:
            raise
        except Exception:
            raise PlanError('SDK_RESPONSE_PARSE') from None
        return project_mock_page(plan,operation,encoded)['private_projection'] | (
            {'NextToken':filtered['NextToken']} if 'NextToken' in filtered else {})


def _pages(fixtures, operations):
    _shape(fixtures, frozenset(operations), 'SDK_FIXTURE_OPERATIONS')
    count = size = 0
    result = {}
    for operation in operations:
        pages = fixtures[operation]
        _require(type(pages) is list and 1 <= len(pages) <= MAX_FIXTURE_PAGES,'SDK_FIXTURE_PAGES')
        count += len(pages)
        _require(count <= MAX_FIXTURE_PAGES, 'SDK_FIXTURE_LIMIT')
        result[operation] = []
        for entry in pages:
            _require(type(entry) is tuple and len(entry)==2 and type(entry[0]) is int
                     and 100<=entry[0]<=599 and type(entry[1]) is bytes and len(entry[1]) <= MAX_BYTES,
                     'SDK_FIXTURE_PAGE')
            size += len(entry[1])
            _require(size <= MAX_FIXTURE_BYTES, 'SDK_FIXTURE_LIMIT')
            result[operation].append(entry)
    return result


def _decode(raw):
    try:
        frame = json.loads(raw.decode('ascii'),object_pairs_hook=_unique)
        _shape(frame,_FRAME_FIELDS,'SDK_FRAME_FIELDS')
        _require(authority.canonical(frame)==raw,'SDK_FRAME_ENCODING')
        return frame
    except PlanError:
        raise
    except Exception:
        raise PlanError('SDK_FRAME_ENCODING') from None


def _serve(review, conn, fixtures, window, result, *, sign_fixture=None, retrieve=None):
    codec = SdkModelCodec()
    conn.setblocking(False)
    received_bytes = 0
    with selectors.DefaultSelector() as selector:
        selector.register(conn,selectors.EVENT_READ)
        for operation in review.plan['operations']:
            continuation = None
            seen = set()
            offset = 0
            while True:
                _require(result['requests'] < review.plan['max_attempts'], 'SDK_ATTEMPT_LIMIT')
                deadline = window.check() + pilot.PAGE_DEADLINE_SECONDS
                raw = pilot._read_frame(conn,selector,window,deadline,minimum=1,maximum=REQUEST_LIMIT)
                frame = _decode(raw)
                _require(frame['schema']==pilot.SCHEMA and frame['approval_sha256']==review.digest
                         and type(frame['attempt']) is int and frame['attempt']==result['requests']+1,
                         'SDK_FRAME_SCOPE')
                intent = codec.request(review.plan,operation,frame['request'],continuation)
                if sign_fixture is not None:
                    window = sign_fixture(intent, window, deadline)
                window.wait(deadline)
                result['requests'] += 1
                binding = sha256(raw).digest()
                try:
                    if retrieve is None:
                        status, body = fixtures[operation][offset]
                    else:
                        window, status, body = retrieve(intent, window, deadline)
                    received_bytes += len(body)
                    _require(received_bytes <= MAX_FIXTURE_BYTES, 'SDK_FIXTURE_LIMIT')
                    page = codec.response(review.plan,operation,status,body)
                    continuation = page.get('NextToken')
                    if continuation is not None:
                        _require(continuation not in seen,'SDK_REPEATED_CONTINUATION')
                        seen.add(continuation)
                    offset += 1
                    if fixtures is not None:
                        _require((continuation is None)==(offset==len(fixtures[operation])), 'SDK_FIXTURE_CHAIN')
                    encoded = authority.canonical(page)
                    _require(len(encoded)<=MAX_BYTES,'SDK_RESPONSE_SIZE')
                except PlanError as exc:
                    if str(exc) in RESPONSE_ERRORS:
                        status_byte = b'D' if str(exc)=='SDK_QUERY_DENIED' else b'E'
                        pilot._send_frame(conn,selector,status_byte+binding,window,deadline)
                    raise
                pilot._send_frame(conn,selector,b'P'+binding+encoded,window,deadline)
                if continuation is None:
                    break
            result['completed_operations'] += 1


def serve_fixture(context, confirmed, fixtures, conn, *, worker_uid, cancelled):
    """Check RC81 requests on a locally connected, synthetic-only SDK peer."""
    result = {'status':'SDK_FIXTURE_STOPPED', 'stop':None, 'requests':0, 'completed_operations':0,
              'actual_dispatch':False,'live_admission':'DENIED'}
    try:
        _require(type(worker_uid) is int and 0 < worker_uid < 2**32-1
                 and os.geteuid()!=0 and worker_uid!=os.geteuid()
                 and execution._verified_peer(conn,worker_uid),'SDK_WORKER_UNVERIFIED')
        reviewed = pilot._review(context)
        _require(type(confirmed) is str and reviewed.digest==confirmed,'SDK_APPROVAL_MISMATCH')
        _serve(reviewed,conn,_pages(fixtures,reviewed.plan['operations']),pilot._Window(reviewed.lease,cancelled),result)
        result['status'] = 'SDK_FIXTURE_COMPLETE'
    except PlanError as exc:
        result['stop'] = str(exc)
    except Exception:
        result['stop'] = 'SDK_FIXTURE_FAILED'
    finally:
        if type(conn) is socket.socket:
            conn.close()
    return result
