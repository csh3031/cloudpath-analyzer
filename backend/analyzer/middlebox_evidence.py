"""Explicit offline assertions about a selected EC2 forwarding hop."""

from hashlib import sha256
from ipaddress import IPv4Address
import re
from typing import NamedTuple

from backend.iac.plan_adapter import _read

FORMAT = 'cloudpath-middlebox-evidence-v1'
PORT_FORMAT = 'cloudpath-middlebox-evidence-v2'
CHAIN_FORMAT = 'cloudpath-middlebox-evidence-v3'
TRACKING_FORMAT = 'cloudpath-middlebox-evidence-v4'
SOURCE_TRANSLATION_FORMAT = 'cloudpath-middlebox-evidence-v5'
SOURCE_TRANSLATION_CHAIN_FORMAT = 'cloudpath-middlebox-evidence-v6'
DUAL_VPC_TRANSLATION_FORMAT = 'cloudpath-middlebox-evidence-v7'
MAX_MIDDLEBOX_HOPS = 4
DEVICES = ('source_dest_check', 'os_forwarding', 'policy_allows_flow')
_SHA256 = re.compile(r'[0-9a-f]{64}')
_ENI = re.compile(r'eni-[0-9a-f]{8,17}')


class MiddleboxEvidence(NamedTuple):
    bound: bool
    checks: dict
    port_translations: list
    return_tracking: dict
    source_translation: dict | None
    source_translations: list
    destination_translation: dict | None


def _source_translations(value, flow):
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_MIDDLEBOX_HOPS:
        raise ValueError('중간장비 주소 변환은 순서대로 1~4개를 제출하세요.')
    addresses = {flow['source_ip'], flow['destination_ip']}
    enis = set()
    for item in value:
        if (not isinstance(item, dict)
                or set(item) != {'eni_id', 'source_ip', 'source_port', 'destination_port'}
                or not isinstance(item['eni_id'], str) or not _ENI.fullmatch(item['eni_id'])
                or item['eni_id'] in enis
                or not isinstance(item['source_ip'], str)
                or str(IPv4Address(item['source_ip'])) != item['source_ip']
                or item['source_ip'] in addresses
                or any(type(item[k]) is not int or not 1 <= item[k] <= 65535
                       for k in ('source_port', 'destination_port'))):
            raise ValueError('중간장비별 고유 ENI·IPv4 주소와 유효한 TCP 포트가 필요합니다.')
        enis.add(item['eni_id'])
        addresses.add(item['source_ip'])
    return value


def read_middlebox_evidence(raw, inputs, flow):
    doc = _read(raw)
    if not isinstance(doc, dict) or doc.get('format') not in (
            FORMAT, PORT_FORMAT, CHAIN_FORMAT, TRACKING_FORMAT,
            SOURCE_TRANSLATION_FORMAT, SOURCE_TRANSLATION_CHAIN_FORMAT, DUAL_VPC_TRANSLATION_FORMAT):
        raise ValueError('중간장비 근거 JSON 형식이 올바르지 않습니다.')
    fields = {'format', 'input_sha256', 'flow', 'checks'}
    if doc['format'] == PORT_FORMAT:
        fields.add('port_translation')
    if doc['format'] in (CHAIN_FORMAT, TRACKING_FORMAT):
        fields.add('port_translations')
    if doc['format'] == TRACKING_FORMAT:
        fields.add('return_tracking')
    if doc['format'] == SOURCE_TRANSLATION_FORMAT:
        fields.add('source_translation')
    if doc['format'] in (SOURCE_TRANSLATION_CHAIN_FORMAT, DUAL_VPC_TRANSLATION_FORMAT):
        fields.add('source_translations')
    if doc['format'] == DUAL_VPC_TRANSLATION_FORMAT:
        fields.add('destination_translation')
    if set(doc) != fields:
        raise ValueError('중간장비 근거 JSON 형식이 올바르지 않습니다.')
    hashes = doc['input_sha256']
    if (not isinstance(hashes, dict) or hashes.keys() != inputs.keys()
            or any(not isinstance(v, str) or not _SHA256.fullmatch(v) for v in hashes.values())):
        raise ValueError('중간장비 근거에는 원본 SHA-256 지문이 필요합니다.')
    bound_flow = doc['flow']
    if (not isinstance(bound_flow, dict) or bound_flow.keys() != flow.keys()
            or any(type(bound_flow[k]) is not type(v) for k, v in flow.items())):
        raise ValueError('중간장비 근거에는 요청 주소·포트·프로토콜이 필요합니다.')
    checks = doc['checks']
    if not isinstance(checks, list) or not 1 <= len(checks) <= 16:
        raise ValueError('중간장비 근거는 1개 이상 16개 이하의 검사 행을 지원합니다.')
    indexed = {}
    for row in checks:
        if (not isinstance(row, dict)
                or set(row) != {'direction', 'layer', 'eni_id', *DEVICES}
                or row['direction'] not in ('request', 'response')
                or row['layer'] not in ('source', 'destination')
                or not isinstance(row['eni_id'], str) or not _ENI.fullmatch(row['eni_id'])
                or any(row[k] is not None and type(row[k]) is not bool for k in DEVICES)):
            raise ValueError('중간장비 검사 행의 방향·대상·값이 올바르지 않습니다.')
        key = (row['direction'], row['layer'])
        indexed.setdefault(key, []).append(row)
    bound = hashes == {k: sha256(v).hexdigest() if v is not None else '0' * 64
                       for k, v in inputs.items()} and bound_flow == flow
    translations = []
    if doc['format'] == PORT_FORMAT:
        translations = [doc['port_translation']]
    elif doc['format'] in (CHAIN_FORMAT, TRACKING_FORMAT):
        translations = doc['port_translations']
        if not isinstance(translations, list) or not (1 if doc['format'] == TRACKING_FORMAT else 2) <= len(translations) <= 4:
            raise ValueError('포트 변환 장비 수가 입력 형식의 허용 범위를 벗어났습니다.')
    previous = flow
    seen = set()
    for item in translations:
        if (not isinstance(item, dict)
                or set(item) != {'eni_id', 'source_port', 'destination_port'}
                or not isinstance(item['eni_id'], str) or not _ENI.fullmatch(item['eni_id'])
                or item['eni_id'] in seen
                or any(type(item[k]) is not int or not 1 <= item[k] <= 65535
                       for k in ('source_port', 'destination_port'))
                or all(item[k] == previous[k] for k in ('source_port', 'destination_port'))):
            raise ValueError('중간장비 포트 변환에는 고유 ENI와 변경된 TCP 포트가 필요합니다.')
        previous = item
        seen.add(item['eni_id'])
    tracking = doc.get('return_tracking', {})
    if (not isinstance(tracking, dict) or not tracking.keys() <= seen
            or any(type(value) is not bool for value in tracking.values())):
        raise ValueError('응답 연결 추적은 변환 ENI별 불리언이어야 합니다.')
    source_translation = doc.get('source_translation')
    if doc['format'] == SOURCE_TRANSLATION_FORMAT:
        if (not isinstance(source_translation, dict)
                or set(source_translation) not in ({'eni_id', 'source_ip'}, {'eni_id', 'source_ip', 'source_port'})
                or ('source_port' in source_translation and (type(source_translation['source_port']) is not int
                    or not 1 <= source_translation['source_port'] <= 65535))
                or not isinstance(source_translation['eni_id'], str)
                or not _ENI.fullmatch(source_translation['eni_id'])
                or not isinstance(source_translation['source_ip'], str)
                or str(IPv4Address(source_translation['source_ip'])) != source_translation['source_ip']
                or source_translation['source_ip'] == flow['source_ip']):
            raise ValueError('출발지 주소 변환에는 장비 ENI와 다른 IPv4 주소가 필요합니다.')
    source_chain = (_source_translations(doc['source_translations'], bound_flow)
                    if doc['format'] in (SOURCE_TRANSLATION_CHAIN_FORMAT, DUAL_VPC_TRANSLATION_FORMAT) else [])
    destination = None
    if doc['format'] == DUAL_VPC_TRANSLATION_FORMAT:
        destination, = _source_translations([doc['destination_translation']], bound_flow)
        if any(row['eni_id'] == destination['eni_id'] or row['source_ip'] == destination['source_ip']
               for row in source_chain):
            raise ValueError('두 VPC의 변환 장비와 IPv4 주소는 서로 달라야 합니다.')
    if source_chain:
        scopes = {item['eni_id']: {('request', 'source'), ('response', 'destination')} for item in source_chain}
        if destination is not None:
            scopes[destination['eni_id']] = {('request', 'destination'), ('response', 'source')}
        if any((row['direction'], row['layer']) not in scopes.get(row['eni_id'], ())
               for row in checks):
            raise ValueError('변환 장비의 요청 송신 측·응답 수신 측 검사만 제출하세요.')
    return MiddleboxEvidence(bound, indexed, translations, tracking, source_translation, source_chain, destination)


def evaluate_middlebox_evidence(evidence, direction, layer, eni_id):
    if not evidence.bound:
        return {'status': 'UNKNOWN', 'reason': 'MIDDLEBOX_EVIDENCE_BINDING_MISMATCH'}
    rows = evidence.checks.get((direction, layer), [])
    if evidence.source_translations:
        rows = [row for row in rows if row['eni_id'] == eni_id]
    if not rows:
        return {'status': 'UNKNOWN', 'reason': 'MIDDLEBOX_EVIDENCE_MISSING'}
    if any(row['eni_id'] != eni_id for row in rows):
        return {'status': 'UNKNOWN', 'reason': 'MIDDLEBOX_EVIDENCE_CONFLICT'}
    checks = {}
    for key in DEVICES:
        values = {row[key] for row in rows if row[key] is not None}
        if len(values) > 1:
            return {'status': 'UNKNOWN', 'reason': 'MIDDLEBOX_EVIDENCE_CONFLICT'}
        checks[key] = next(iter(values), None)
    if checks['source_dest_check'] is True or any(checks[k] is False for k in DEVICES[1:]):
        return {'status': 'BLOCK_CANDIDATE', 'reason': 'MIDDLEBOX_ASSERTION_BLOCKED', 'checks': checks}
    if None in checks.values():
        return {'status': 'UNKNOWN', 'reason': 'MIDDLEBOX_EVIDENCE_INCOMPLETE', 'checks': checks}
    return {'status': 'CONDITIONAL_CANDIDATE', 'reason': 'MIDDLEBOX_ASSERTION_CONDITIONAL', 'checks': checks}


def translated_policy_ports(evidence, eni_id, reply, source_port, destination_port, *, paired, nat_mode):
    """Select ingress/egress policy ports for a bound, bidirectionally selected ENI."""
    if evidence is None:
        return None
    previous = dict(source_port=source_port, destination_port=destination_port)
    for translation in evidence.port_translations:
        if translation['eni_id'] == eni_id:
            break
        previous = translation
    else:
        return None
    if not evidence.bound:
        return dict(status='UNKNOWN', reason='MIDDLEBOX_EVIDENCE_BINDING_MISMATCH')
    if nat_mode or not paired:
        return dict(status='UNKNOWN', reason='MIDDLEBOX_TRANSLATION_PATH_UNCONFIRMED')
    ingress, egress = ((translation['source_port'], previous['source_port']) if reply
                       else (previous['destination_port'], translation['destination_port']))
    return dict(status='CONDITIONAL_CANDIDATE', reason='MIDDLEBOX_PORT_TRANSLATION_ASSUMED',
                ingress_port=ingress, egress_port=egress)
