from io import BytesIO
import json
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from zipfile import ZipFile

import pytest

from backend.iac.plan_adapter import load_plan
from backend.iac.trace_path_selection import select_trace_path
from backend.iac.upload_snapshot import load_snapshot
from scripts.serve_cloudpath import AnalysisApp, create_server
from test_iac_managed_services import plan
from test_plan_adapter import raw, row
from test_upload_snapshot import entry


HCL = b'''resource "aws_vpc" "first" { cidr_block = "10.1.0.0/16" }
resource "aws_vpc" "second" { cidr_block = "10.2.0.0/16" }
resource "aws_subnet" "first" {
  vpc_id = aws_vpc.first.id
  cidr_block = "10.1.1.0/24"
}
resource "aws_subnet" "second" {
  vpc_id = aws_vpc.second.id
  cidr_block = "10.2.1.0/24"
}
resource "aws_instance" "first" {
  subnet_id = aws_subnet.first.id
  private_ip = "10.1.1.10"
}
resource "aws_instance" "second" {
  subnet_id = aws_subnet.second.id
  private_ip = "10.2.1.20"
}
resource "aws_vpc_peering_connection" "join" {
  vpc_id = aws_vpc.first.id
  peer_vpc_id = aws_vpc.second.id
}
resource "aws_ec2_transit_gateway" "hub" {}
resource "aws_route_table" "first" {
  vpc_id = aws_vpc.first.id
  route {
    cidr_block = "10.2.0.0/16"
    vpc_peering_connection_id = aws_vpc_peering_connection.join.id
  }
}
resource "aws_route_table" "second" {
  vpc_id = aws_vpc.second.id
  route {
    cidr_block = "10.1.0.0/16"
    vpc_peering_connection_id = aws_vpc_peering_connection.join.id
  }
}
resource "aws_route_table_association" "first" {
  subnet_id = aws_subnet.first.id
  route_table_id = aws_route_table.first.id
}
resource "aws_route_table_association" "second" {
  subnet_id = aws_subnet.second.id
  route_table_id = aws_route_table.second.id
}
'''
TARGET = b'vpc_peering_connection_id = aws_vpc_peering_connection.join.id'
TGW = b'transit_gateway_id = aws_ec2_transit_gateway.hub.id'
RETURN_ASSOCIATION = b'route_table_id = aws_route_table.second.id'


def zip_input(source):
    project = BytesIO()
    with ZipFile(project, 'w') as archive:
        archive.writestr('main.tf', source)
    return project.getvalue()


def app_for(source=HCL):
    return AnalysisApp(*load_snapshot([entry('project.zip', zip_input(source))], root='.'))


def request_for(app, **updates):
    return {
        'source': 0, 'destination': 1, 'protocol': 'tcp', 'source_port': 49152, 'destination_port': 443,
        'input_identity': app.identity,
    } | updates


@pytest.mark.parametrize('mode', ['peering', 'tgw'])
def test_topology_zip_selects_existing_form_with_original_tuple(mode):
    app = app_for(HCL.replace(TARGET, TGW) if mode == 'tgw' else HCL)
    request = request_for(app)
    result = select_trace_path(app, request)
    assert result['mode'] == mode
    assert result['input_identity'] == app.identity and result['selection'] == request
    assert result['params'] == {
        'source_ip': '10.1.1.10', 'destination_ip': '10.2.1.20',
        'source_port': 49152, 'destination_port': 443, 'protocol': 'tcp',
    }
    assert set(result) == {'input_identity', 'selection', 'mode', 'target', 'params'}


@pytest.mark.parametrize('source', [
    HCL.replace(RETURN_ASSOCIATION, b'route_table_id = aws_route_table.absent.id'),
    HCL.replace(TARGET, TGW, 1),
    HCL.replace(b'peer_vpc_id = aws_vpc.second.id', b'peer_vpc_id = aws_vpc.first.id'),
    HCL.replace(TARGET, TARGET + b'\n    ' + TGW, 1),
    HCL.replace(TARGET, TARGET + b'\n    state = "blackhole"', 1),
    HCL.replace(TARGET, TARGET + b'\n    }\n    route { cidr_block = "10.2.1.0/24"\n    ' + TGW, 1),
    HCL.replace(TARGET, TARGET + b'\n    }\n    route { cidr_block = "10.2.0.0/16"\n    ' + TARGET, 1),
], ids=['missing_return', 'different_targets', 'wrong_peer', 'multi_target', 'blackhole',
        'more_specific', 'ambiguous_prefix'])
def test_incomplete_or_conflicting_route_leaves_explicit_selection(source):
    app = app_for(source)
    result = select_trace_path(app, request_for(app))
    assert result['mode'] is None and result['reason']
    assert 'params' not in result and 'target' not in result


def test_cross_vpc_udp_is_not_relabelled_tcp():
    app = app_for()
    result = select_trace_path(app, request_for(app, protocol='udp'))
    assert result['mode'] is None and result['selection']['protocol'] == 'udp'


@pytest.mark.parametrize('updates', [
    {'input_identity': 'stale'}, {'source': True}, {'destination': 42}, {'destination_port': 0},
    {'destination': 0}, {'files': {}},
], ids=['stale_input', 'boolean_endpoint', 'out_of_range', 'invalid_port', 'same_endpoint', 'extra_fields'])
def test_path_selection_rejects_invalid_request(updates):
    app = app_for()
    with pytest.raises(ValueError):
        select_trace_path(app, request_for(app, **updates))


def test_path_selection_http_stays_behind_origin_token_and_strict_json():
    app = app_for()
    with create_server(app, 0) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            origin = f'http://127.0.0.1:{server.server_port}'
            url = origin + '/api/trace-path-selection'
            headers = {'Content-Type': 'application/json', 'Origin': origin, 'X-CloudPath-Token': app.token}
            body = json.dumps(request_for(app)).encode()
            with urlopen(Request(url, body, headers), timeout=3) as response:
                assert json.load(response)['mode'] == 'peering'
            for rejected, status_code in [
                (Request(url, body, headers | {'Origin': 'http://example.invalid'}), 403),
                (Request(url, body, headers | {'X-CloudPath-Token': 'stale'}), 403),
                (Request(url, body[:-1] + b', "source": 0}', headers), 400),
            ]:
                with pytest.raises(HTTPError) as error:
                    urlopen(rejected, timeout=3)
                assert error.value.code == status_code
        finally:
            server.shutdown()
            worker.join()


@pytest.mark.parametrize('masked', [False, True], ids=['resolved_plan', 'masked_plan'])
def test_plan_uses_only_resolved_route_targets(masked):
    rows = []
    pairs = [('first', '10.1', '10.2', '10'), ('second', '10.2', '10.1', '20')]
    for name, own, other, ip in pairs:
        rows.extend([
            row('aws_vpc', name, {'id': 'vpc-'+name, 'cidr_block': own+'.0.0/16'}),
            row('aws_subnet', name, {'id': 'sn-'+name, 'vpc_id': 'vpc-'+name, 'cidr_block': own+'.1.0/24'}),
            row('aws_instance', name, {'subnet_id': 'sn-'+name, 'private_ip': own+'.1.'+ip}),
            row('aws_route_table', name, {'id': 'rt-'+name, 'vpc_id': 'vpc-'+name, 'route': [
                {'cidr_block': other+'.0.0/16', 'vpc_peering_connection_id': 'pcx-planned'},
            ]}),
            row('aws_route_table_association', name, {'route_table_id': 'rt-'+name, 'subnet_id': 'sn-'+name}),
        ])
    rows.append(row('aws_vpc_peering_connection', 'join', {
        'id': 'pcx-planned', 'vpc_id': 'vpc-first', 'peer_vpc_id': 'vpc-second',
    }))
    document = plan(rows)
    if masked:
        document['resource_changes'][3]['change']['after_unknown']['route'] = True
    app = AnalysisApp(*load_plan(raw(document)))
    result = select_trace_path(app, request_for(app))
    assert result['mode'] == (None if masked else 'peering')
