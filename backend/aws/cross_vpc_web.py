"""Common offline upload contract for direct Peering and single-TGW evidence."""

from ipaddress import IPv4Address

from backend.aws.peering_evidence import _load
from backend.iac.upload_snapshot import validate_files


OPTIONAL_FILES = ('source_prefix_list', 'destination_prefix_list', 'sg_reference')
_QUERY = ('source_ip','destination_ip','source_port','destination_port')


def analyze_cross_vpc_upload(data, identity, link_role, engine, max_bytes, *, extra_files=()):
    roles = ('source_file','destination_file',link_role)
    optional = (*OPTIONAL_FILES,*extra_files)
    required = {'input_identity','protocol',*_QUERY,*roles}
    if (not isinstance(data,dict) or not required <= set(data) <= required | set(optional)
            or data['input_identity'] != identity or data['protocol'] != 'tcp'):
        raise ValueError('Invalid cross-VPC request or stale page')
    raw = {}
    for role in (*roles,*optional):
        if role not in data:
            continue
        name, content = validate_files([data[role]],allow_plan=True)[0]
        if not name.endswith('.json'):
            raise ValueError('JSON only')
        raw[role] = content
    if sum(map(len,raw.values())) > max_bytes:
        raise ValueError('Total file size exceeds 5 MiB')
    for key in _QUERY[:2]:
        value = data[key]
        if not isinstance(value,str) or str(IPv4Address(value)) != value:
            raise ValueError('Explicit IPv4 required')
    for key in _QUERY[2:]:
        if type(data[key]) is not int or not 1 <= data[key] <= 65535:
            raise ValueError('Invalid TCP port')
    result = engine(*(raw[k] for k in roles),*(data[k] for k in _QUERY),
                    **{k+'_raw':raw[k] for k in optional if k in raw})
    views = []
    for role in roles[:2]:
        evidence_id,meta,inv = _load(raw[role])
        vpc = inv['Vpcs'][0]
        subnets = [{'id':s['SubnetId'],'cidr':s['CidrBlock']} for s in inv['Subnets']]
        instances = [{'id':i['InstanceId'],'subnet_id':i['SubnetId'],'ip':i.get('PrivateIpAddress')}
                     for reservation in inv['Reservations'] for i in reservation['Instances']]
        views.append(dict(identity=evidence_id,id=vpc['VpcId'],cidr=vpc['CidrBlock'],region=meta['region'],
                          subnets=subnets,instances=instances))
    return {'result':result,'vpcs':views}
