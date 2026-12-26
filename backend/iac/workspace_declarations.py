"""Bind forms to the existing hypothesis schemas. No authority or runtime claims."""
from hashlib import sha256
from ipaddress import IPv4Address
import re

from backend.aws import egress_session_evidence as public_nat
from backend.aws import private_nat_evidence as private_nat
from backend.aws import s3_authorization_evidence as auth
from backend.aws import tgw_evidence
from backend.aws.local_exports import encode, entry
from backend.aws.snapshot import load_aws_snapshot
from backend.iac.plan_adapter import _read
from backend.iac.upload_snapshot import MAX_BYTES, validate_files



def manual_identities(body):
    from backend.aws.iam_inventory import COLLECTIONS, SCHEMA, register_iam_inventory
    try:
        params = body['params']
        check(body['mode'] == 'local_iam' and body['files'] == {} and
              type(params) is dict and set(params) == {'account', 'at', 'arns'})
        arns = params['arns']
        check(type(arns) is list and 0 < len(arns) <= 256)
        rows = []
        for arn in arns:
            check(type(arn) is str and len(arn) <= 600)
            kind = arn.split(':', 5)[5].split('/', 1)[0].upper()
            rows.append(dict(arn=arn, kind=kind, unique_id=None))
        raw = encode(dict(schema=SCHEMA, account_id=params['account'], registered_at=params['at'],
                          layer='HYPOTHETICAL', source='MANUAL', complete=dict.fromkeys(COLLECTIONS, False),
                          identities=rows, policies=[], attachments=[]))
        result = register_iam_inventory(raw)
        keys = ('base_layer', 'base_source', 'base_identity', 'counts', 'registration_status',
                'base_completeness_asserted', 'effective_completeness', 'authorization_status',
                'api_status', 'live_observation')
        return dict(mode='iam', source='MANUAL', verified_account='UNKNOWN', verified_time='UNKNOWN',
                    verified_region='UNKNOWN', page_coverage='UNKNOWN', permissions='NOT_EVALUATED',
                    session='UNKNOWN', live_observation=False, result={k: result[k] for k in keys})
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        raise ValueError('같은 계정의 IAM 주체 ARN과 시간대가 있는 등록 시각을 확인하세요.') from None


def check(value):
    if not value:
        raise ValueError('Invalid scenario')


def content(item):
    name, raw = validate_files([item], allow_plan=True)[0]
    check(name.endswith('.json') and raw)
    return raw


def s3_form(data, budget):
    check(set(data) == {'request', 'documents'})
    request, docs = data['request'], data['documents']
    check(type(docs) is dict and set(docs) == set(auth.LAYERS))
    policies = {}
    for layer, group in docs.items():
        check(type(group) is list and len(group) <= 16)
        if layer != 'identity':
            check(len(group) <= 1)
        policies[layer] = []
        for item in group:
            raw = content(item)
            budget -= len(raw)
            check(budget >= 0)
            document = _read(raw)
            if layer == 'bucket' and set(document) == {'Policy'}:
                check(type(document['Policy']) is str)
                document = _read(document['Policy'].encode())
            check(set(document) <= {'Version', 'Id', 'Statement'} and
                  document.get('Version') == '2012-10-17' and
                  isinstance(document.get('Statement'), (list, dict)) and document['Statement'])
            check(document not in policies[layer])
            policies[layer].append(document)
    payload = encode(dict(schema='cloudpath-s3-authz-v1', request=request,
                          policies=policies, complete=dict.fromkeys(auth.LAYERS, False),
                          assertions=dict.fromkeys(auth.ASSERTIONS, False)))
    auth.analyze_s3_authorization(payload)
    return 'authorization', payload


def nat_form(ctx, body, data):
    public = body['mode'] == 'aws_egress'
    keys = {'nat_gateway_id', 'nat_private_ip', 'translated_source_port', 'assumptions'}
    check(set(data) == (keys | {'nat_public_ip'} if public else keys))
    check(re.fullmatch(r'nat-[a-f0-9]{8,17}', data['nat_gateway_id']))
    for key in {'nat_private_ip'} | ({'nat_public_ip'} if public else set()):
        check(str(IPv4Address(data[key])) == data[key])
    check(type(data['translated_source_port']) is int and 1024 <= data['translated_source_port'] <= 65535)
    flags = public_nat.NAT_RETURN_ASSUMPTIONS if public else private_nat.ASSUMPTIONS
    check(type(data['assumptions']) is dict and set(data['assumptions']) == set(flags)
          and all(type(v) is bool for v in data['assumptions'].values()))
    params = body['params']
    session = {k: params[k] for k in ('destination_ip', 'source_port', 'destination_port')}
    if public:
        index = params['source']
        check(type(index) is int and 0 <= index < len(ctx['endpoints']))
        session.update(source_ip=ctx['endpoints'][index]['ip'], protocol=params['protocol'])
        return 'nat_return', encode(dict(data, format=public_nat.NAT_RETURN_FORMAT,
                                        input_identity=ctx['input_identity'], scenario=session))
    files = body['files']
    raw = content(files['tgw_file'])
    prefix = 'sha256-tgw-chain-v1:' if _read(raw)['format'] == tgw_evidence.CHAIN_FORMAT else 'sha256-tgw-v1:'
    return 'private_nat', encode(dict(data, **session, source_ip=params['source_ip'],
        format=private_nat.FORMAT, source_input_identity=load_aws_snapshot(content(files['source_file']))[1],
        destination_input_identity=load_aws_snapshot(content(files['destination_file']))[1],
        tgw_input_identity=prefix + sha256(raw).hexdigest()))



def translation_form(body, data):
    from backend.aws.eks_service_session_evidence import FORMAT, PROFILE, SAME_NODE_PROFILE, fingerprint
    from backend.aws.eks_pod_evidence import index
    from backend.aws.peering_evidence import _timestamp
    check(set(data) == {'profile', 'at'})
    _timestamp(data['at'])
    profile = data['profile']
    check(type(profile) is dict and set(profile) in (set(PROFILE), set(SAME_NODE_PROFILE)))
    check(profile['proxy_mode'] in ('unknown', 'iptables'))
    check(all(type(v) is bool for k, v in profile.items() if k != 'proxy_mode'))
    files, params = body['files'], body['params']
    eks = content(files['eks'])
    pods = index(_read(eks)['pods'], True)
    uid = pods[params['source_namespace'], params['source_pod']]['metadata']['uid']
    # Completeness covers only the selected v1 assumptions, never the Kubernetes lists.
    return 'translation', encode(dict(format=FORMAT, profile=profile, collected_at=data['at'],
        complete=profile in (PROFILE, SAME_NODE_PROFILE), source_pod_uid=uid,
        eks_input_identity=fingerprint('sha256-eks-pod-v1', eks),
        service_input_identity=fingerprint('sha256-eks-service-v1', content(files['service'])),
        policy_input_identity=fingerprint('sha256-eks-network-policy-v1', content(files['policy']))))


def bind_declaration(ctx, body, declaration):
    try:
        mode = body['mode']
        check(mode in ctx['modes'] and body['input_identity'] == ctx['input_identity'])
        check(type(body['files']) is dict and type(declaration) is dict)
        budget = MAX_BYTES - sum(len(content(item)) for item in body['files'].values())
        check(budget >= 0)
        if mode == 'joint_policy':
            role, raw = 'directional_policy', encode(declaration)
        elif mode == 'eks_service_session':
            role, raw = translation_form(body, declaration)
        elif mode in ('aws_egress', 'tgw'):
            role, raw = nat_form(ctx, body, declaration)
        elif mode in ('s3_policy', 's3_ec2', 's3_ecs', 's3_eks'):
            role, raw = s3_form(declaration, budget)
        else:
            raise ValueError
        check(role not in body['files'] and len(raw) <= budget)
        return dict(body, files={**body['files'], role: entry(role+'.json', raw)})
    except (ValueError, TypeError, AttributeError, IndexError, KeyError, OverflowError, RecursionError):
        raise ValueError('직접 입력의 대상·가정·형식과 중복 첨부를 확인하세요.') from None
