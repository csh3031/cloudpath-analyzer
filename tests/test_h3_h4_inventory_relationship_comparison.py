"""Offline V1 relation comparison through the public declaration workflow."""

from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from zipfile import ZipFile
import json

import pytest

from backend.iac.declaration_comparison_web import compare_declaration_upload
from backend.iac.inventory_relationship_comparison import SCHEMA
from backend.iac.provider_schema_audit import AWS
from test_aws_forwarding_evidence import D, E2, I2, pair
from test_aws_inventory import A, G, GW, I, S, T, V
from test_h2g_integrated_f import add, setv
from test_h3_h4_workspace import file_entry
from test_plan_session import change, fixture, get, raw


SECOND_ACL = 'acl-87654321'
SECOND_SG = 'sg-87654321'
NAT = 'nat-12345678'
BOTH_ASSOC = ('rtbassoc-12345678','rtbassoc-87654321')
SRC_ADDR = 'aws_instance.a'
DST_ADDR = 'aws_instance.b'
ALIAS = {
    'aws_vpc.main':V, 'aws_route_table.main':T, 'aws_subnet.a':S, 'aws_subnet.b':D,
    'aws_route_table_association.a':BOTH_ASSOC[0], 'aws_route_table_association.b':BOTH_ASSOC[1],
    SRC_ADDR:I, DST_ADDR:I2, 'aws_security_group.a':G,'aws_security_group.b':SECOND_SG,
    'aws_network_acl.a':A,'aws_network_acl.b':SECOND_ACL,'aws_internet_gateway.main':GW,
    'aws_nat_gateway.main':NAT,
}


def fixture_data():
    plan = fixture()
    add(plan,'aws_internet_gateway','main',dict(id='igw-demo',vpc_id='vpc-demo'))
    add(plan,'aws_nat_gateway','main',dict(id='nat-demo',subnet_id='subnet-b',connectivity_type='public'))
    inventory = pair(dst='10.0.2.20')
    inv = inventory['inventory']
    inv['NatGateways'].append(dict(NatGatewayId=NAT,VpcId=V,SubnetId=D,State='available',ConnectivityType='public'))
    second = deepcopy(inv['SecurityGroups'][0]); second['GroupId'] = SECOND_SG
    inv['SecurityGroups'].append(second)
    second = deepcopy(inv['NetworkAcls'][0]); second['NetworkAclId'] = SECOND_ACL
    second['Associations'] = [{'SubnetId':D,'NetworkAclAssociationId':'aclassoc-87654321'}]
    inv['NetworkAcls'].append(second)
    inv['Reservations'][0]['Instances'][1]['SecurityGroups'] = [{'GroupId':SECOND_SG}]
    next(row for row in inv['NetworkInterfaces'] if row['NetworkInterfaceId']==E2)['Groups'] = [{'GroupId':SECOND_SG}]
    inv['RouteTables'][0]['Associations'] = [
        {'RouteTableAssociationId':association,'Main':False,'SubnetId':subnet,'AssociationState':{'State':'associated'}}
        for association,subnet in zip(BOTH_ASSOC,(S,D))]
    return plan,inventory


def hcl_data(*, missing_ip=False):
    blocks = [
        'terraform { required_providers { aws = { source = "hashicorp/aws" } } }',
        'resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }',
        'resource "aws_route_table" "main" { vpc_id = aws_vpc.main.id }',
        'resource "aws_internet_gateway" "main" { vpc_id = aws_vpc.main.id }',
        '''resource "aws_nat_gateway" "main" {
          subnet_id = aws_subnet.b.id
          connectivity_type = "public"
        }''',
    ]
    for side,num,last in (('a',1,10),('b',2,20)):
        private_ip = f'private_ip = "10.0.{num}.{last}"' if side=='b' or not missing_ip else ''
        blocks.extend([
            f'''resource "aws_subnet" "{side}" {{
              vpc_id = aws_vpc.main.id
              cidr_block = "10.0.{num}.0/24"
            }}''',
            f'''resource "aws_route_table_association" "{side}" {{
              route_table_id = aws_route_table.main.id
              subnet_id = aws_subnet.{side}.id
            }}''',
            f'''resource "aws_network_acl" "{side}" {{
              vpc_id = aws_vpc.main.id
              subnet_ids = [aws_subnet.{side}.id]
            }}''',
            f'''resource "aws_security_group" "{side}" {{
              vpc_id = aws_vpc.main.id
            }}''',
            f'''resource "aws_instance" "{side}" {{
              subnet_id = aws_subnet.{side}.id
              vpc_security_group_ids = [aws_security_group.{side}.id]
              {private_ip}
            }}''',
        ])
    return '\n'.join(blocks).encode()


def schema_data(plan):
    schemas = {}
    for row in plan['configuration']['root_module']['resources']:
        kind,name = row['address'].split('.')
        row.update(type=kind,name=name,schema_version=0,expressions={})
        schemas[kind] = {'version':0,'block':{'attributes':{}}}
    return {'format_version':'1.0','provider_schemas':{AWS:{'resource_schemas':schemas}}}


def request_data(*, plan=None, inventory=None, hcl=None, mapping=None, zip_project=False):
    default_plan,default_inventory = fixture_data()
    plan = deepcopy(default_plan if plan is None else plan)
    schema = schema_data(plan)
    plan_raw = raw(plan)
    inventory_raw = raw(default_inventory if inventory is None else inventory)
    hcl_raw = hcl_data() if hcl is None else hcl
    hcl_name, options = 'main.tf', {}
    if zip_project:
        buf = BytesIO()
        with ZipFile(buf,'w') as zip_file:
            zip_file.writestr('env/main.tf',hcl_raw)
            zip_file.writestr('other/main.tf',hcl_raw)
        hcl_name,hcl_raw,options = 'project.zip',buf.getvalue(),{'root':'env'}
    assertion = {
        'schema':SCHEMA,
        'files':{'hcl':{hcl_name:sha256(hcl_raw).hexdigest()},'project_selection':options,
                 'plan':sha256(plan_raw).hexdigest(),'inventory':sha256(inventory_raw).hexdigest()},
        'addresses':{logical:logical.split('.')[0]+'.'+observed for logical,observed in
                     (ALIAS if mapping is None else mapping).items()},
    }
    return {'input_identity':'base','hcl_files':[file_entry(hcl_name,hcl_raw)],
            'plan_file':file_entry('plan.json',plan_raw),'schema_file':file_entry('schema.json',raw(schema)),
            'inventory_file':file_entry('inventory.json',inventory_raw),
            'relationship_map_file':file_entry('mapping.json',raw(assertion)),**options}


def compare(body):
    before = deepcopy(body)
    out = compare_declaration_upload(body,'base')
    comparison = out['comparison']['inventory_relationships']
    assert body == before
    assert out['inventory_registration']=='NOT_PERFORMED' and not out['session_admission_changed']
    assert comparison['connectivity']==comparison['policy_equivalence']=='NOT_EVALUATED'
    assert comparison['deployment_identity']==comparison['source_authenticity']==comparison['source_freshness']=='NOT_VERIFIED'
    assert not comparison['live_observation']
    domain = json.dumps(comparison)
    assert all(value not in domain for value in (*ALIAS.values(),'10.0.','DO_NOT_COPY'))
    return comparison


def _row(comparison,address,field):
    return next(row for row in comparison['rows'] if (row['address'],row['field'])==(address,field))


@pytest.mark.parametrize('zip_project',[False,True])
def test_real_hcl_plan_and_inventory_with_ec2_acl_sg_associations_and_nat(zip_project):
    result = compare(request_data(zip_project=zip_project))
    assert result['mapped_resources']==14 and result['counts']==dict(
        SAME_RELATIONSHIP=19,DIFFERENT_RELATIONSHIP=0,NOT_COMPARABLE=0)
    assert all(row['status']=='SAME_IPV4_VALUE' for row in result['endpoint_ipv4'])
    assert _row(result,'aws_nat_gateway.main','subnet_id')['source_evidence'] == {
        'hcl':'EXACT_HCL_DECLARATION_LINK','plan':'RESOLVED_PLAN_ID_LINK','inventory':'SUPPLIED_INVENTORY_ID_LINK'}


@pytest.mark.parametrize(('changed','expected'), [
    ('inventory','DIFFERENT_RELATIONSHIP'), ('plan','DIFFERENT_RELATIONSHIP'),
    ('plan_unknown','NOT_COMPARABLE'), ('plan_sensitive','NOT_COMPARABLE'),
    ('inventory_empty','NOT_COMPARABLE'), ('unmapped','NOT_COMPARABLE'),
])
def test_sg_membership_difference_and_unknown_provenance(changed,expected):
    plan,inventory = fixture_data()
    mapping = dict(ALIAS)
    if changed=='inventory':
        inventory['inventory']['Reservations'][0]['Instances'][0]['SecurityGroups'] = [{'GroupId':SECOND_SG}]
    elif changed=='plan':
        setv(plan,SRC_ADDR,'vpc_security_group_ids',['sg-b'])
    elif changed=='plan_unknown':
        change(plan,SRC_ADDR)['after_unknown']['vpc_security_group_ids'] = True
    elif changed=='plan_sensitive':
        change(plan,SRC_ADDR)['after_sensitive']['vpc_security_group_ids'] = True
    elif changed=='inventory_empty':
        inventory['inventory']['Reservations'][0]['Instances'][0]['SecurityGroups'] = []
    else:
        mapping.pop('aws_security_group.a')
    comparison = compare(request_data(plan=plan,inventory=inventory,mapping=mapping))
    result = _row(comparison,SRC_ADDR,'vpc_security_group_ids')
    assert result['status']==expected
    if changed=='inventory':
        assert result['pairwise']==dict(hcl_plan='SAME_TARGETS',hcl_inventory='DIFFERENT_TARGETS',plan_inventory='DIFFERENT_TARGETS')
    if changed=='plan_unknown':
        assert result['pairwise']==dict(hcl_plan='NOT_COMPARABLE',hcl_inventory='SAME_TARGETS',plan_inventory='NOT_COMPARABLE')
        assert result['source_evidence']['plan']=='UNKNOWN_AFTER_APPLY'
    if changed=='plan_sensitive':
        assert result['source_evidence']['plan']=='SENSITIVE'


@pytest.mark.parametrize(('changed','status','source','evidence'), [
    ('inventory','DIFFERENT_IPV4_VALUE','inventory','INVENTORY_PRESENT_UNVERIFIED'),
    ('hcl_absent','NOT_COMPARABLE','hcl','NOT_PROVIDED'),
    ('plan_sensitive','NOT_COMPARABLE','plan','SENSITIVE'),
    ('plan_unknown','NOT_COMPARABLE','plan','UNKNOWN_AFTER_APPLY'),
    ('plan_conflict','NOT_COMPARABLE','plan','UNRESOLVED_REFERENCE_OR_VALUE'),
    ('inventory_absent','NOT_COMPARABLE','inventory','NOT_PROVIDED'),
])
def test_ipv4_value_state_never_emits_addresses(changed,status,source,evidence):
    plan,inventory = fixture_data()
    first = inventory['inventory']['Reservations'][0]['Instances'][0]
    if changed=='inventory':
        first['PrivateIpAddress'] = '10.0.1.44'
    elif changed=='plan_sensitive':
        change(plan,SRC_ADDR)['after_sensitive']['private_ip'] = True
    elif changed=='plan_unknown':
        change(plan,SRC_ADDR)['after_unknown']['private_ip'] = True
    elif changed=='plan_conflict':
        change(plan,SRC_ADDR)['after'] = {**get(plan,SRC_ADDR),'private_ip':'10.0.1.55'}
    elif changed=='inventory_absent':
        del first['PrivateIpAddress']
    result = compare(request_data(plan=plan,inventory=inventory,hcl=hcl_data(missing_ip=changed=='hcl_absent')))
    row = next(row for row in result['endpoint_ipv4'] if row['address']==SRC_ADDR)
    assert row['status']==status and row['source_evidence'][source]==evidence


@pytest.mark.parametrize('fault',['no_inventory','no_map','stale_inventory','stale_plan','stale_hcl','stale_root',
                                   'wrong_kind','unknown_observed','duplicate_target','duplicate_key','swapped_roles'])
def test_misbound_or_ambiguous_map_rejected(fault):
    body = request_data(zip_project=fault=='stale_root')
    if fault in ('no_inventory','no_map'):
        body.pop('inventory_file' if fault=='no_inventory' else 'relationship_map_file')
    elif fault=='stale_root':
        body['root'] = 'other'
    elif fault=='swapped_roles':
        body['inventory_file'],body['plan_file'] = body['plan_file'],body['inventory_file']
    elif fault.startswith('stale_'):
        from base64 import b64decode
        key = {'stale_inventory':'inventory_file','stale_plan':'plan_file','stale_hcl':'hcl_files'}[fault]
        if fault=='stale_hcl':
            entry = body[key][0]
            body[key] = [file_entry(entry['name'],b64decode(entry['content_base64'])+b'\n')]
        else:
            entry = body[key]
            body[key] = file_entry(entry['name'],b64decode(entry['content_base64'])+b'\n')
    else:
        from base64 import b64decode
        data = json.loads(b64decode(body['relationship_map_file']['content_base64']))
        if fault=='wrong_kind':
            data['addresses'][SRC_ADDR] = 'aws_subnet.'+S
        elif fault=='unknown_observed':
            data['addresses'][SRC_ADDR] = 'aws_instance.i-ffffffff'
        elif fault=='duplicate_target':
            data['addresses'][SRC_ADDR] = data['addresses'][DST_ADDR]
        data_raw = raw(data)
        if fault=='duplicate_key':
            data_raw = data_raw.replace(b'"addresses": {',b'"addresses": {"aws_instance.a":"aws_instance.i-ffffffff",',1)
        body['relationship_map_file'] = file_entry('map.json',data_raw)
    with pytest.raises(ValueError):
        compare_declaration_upload(body,'base')
