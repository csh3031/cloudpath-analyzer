from io import BytesIO
import json
from zipfile import ZipFile

import pytest

from backend.iac.plan_adapter import load_plan
from backend.iac.upload_snapshot import load_snapshot
from scripts.serve_cloudpath import AnalysisApp
from test_iac_managed_services import plan
from test_plan_adapter import raw, row
from test_upload_snapshot import entry


HCL = b'''resource "aws_vpc" "first" { cidr_block = "10.1.0.0/16" }
resource "aws_vpc" "second" { cidr_block = "10.2.0.0/16" }
resource "aws_subnet" "nodes" {
  vpc_id = aws_vpc.first.id
  cidr_block = "10.1.1.0/24"
}
resource "aws_security_group" "eks" { vpc_id = aws_vpc.first.id }
resource "aws_vpc_peering_connection" "link" {
  vpc_id = aws_vpc.first.id
  peer_vpc_id = aws_vpc.second.id
}
resource "aws_eks_cluster" "main" {
  name = "synthetic"
  vpc_config {
    subnet_ids = [aws_subnet.nodes.id]
    security_group_ids = [aws_security_group.eks.id]
  }
}
resource "aws_eks_node_group" "nodes" {
  cluster_name = aws_eks_cluster.main.name
  subnet_ids = [aws_subnet.nodes.id]
}
'''

PEER = 'aws_vpc_peering_connection.link'
CLUSTER = 'aws_eks_cluster.main'
NODES = 'aws_eks_node_group.nodes'
LEFT_VPC = 'aws_vpc.first'
RIGHT_VPC = 'aws_vpc.second'
SUBNET = 'aws_subnet.nodes'


def graph_for(app):
    payload = app.html.split(b'id="graph-data">', 1)[1].split(b'</script>', 1)[0]
    return json.loads(payload)


def hcl_app(source=HCL):
    project = BytesIO()
    with ZipFile(project, 'w') as archive:
        archive.writestr('main.tf', source)
    return AnalysisApp(*load_snapshot([entry('project.zip', project.getvalue())], root='.'))


def service_edges(graph):
    return {
        (edge['source'], edge['target'], edge['relation'])
        for edge in graph['edges'] if edge['kind'] == 'service_configuration'
    }


def test_terraform_zip_to_visible_service_graph():
    app = hcl_app()
    graphs = graph_for(app)
    graph = graphs['network_graph']
    assert graphs['input_identity'] == app.identity
    assert {PEER, CLUSTER, NODES} <= {node['id'] for node in graph['nodes']}
    assert service_edges(graph) == {
        (PEER, LEFT_VPC, 'peering_requester'),
        (PEER, RIGHT_VPC, 'peering_accepter'),
        (CLUSTER, SUBNET, 'eks_subnet'),
        (CLUSTER, 'aws_security_group.eks', 'eks_cluster_sg'),
        (NODES, CLUSTER, 'eks_cluster'),
        (NODES, SUBNET, 'eks_subnet'),
    }
    assert {e['target'] for e in graph['edges'] if e['source'] == LEFT_VPC
            and e['relation'] == 'contains'} >= {CLUSTER, NODES}
    assert not graph['metadata']['packet_path_available']
    assert not any(edge['packet_traversable'] for edge in graph['edges'])


@pytest.mark.parametrize('peer', [
    b'"vpc-unavailable"', b'aws_subnet.nodes.id', b'aws_vpc.second.cidr_block',
], ids=['absent', 'wrong_type', 'wrong_attribute'])
def test_unresolved_peering_side_does_not_create_connection(peer):
    app = hcl_app(HCL.replace(b'peer_vpc_id = aws_vpc.second.id', b'peer_vpc_id = ' + peer))
    graph = graph_for(app)['network_graph']
    assert (PEER, LEFT_VPC, 'peering_requester') in service_edges(graph)
    assert not any(source == PEER and relation == 'peering_accepter'
                   for source, _, relation in service_edges(graph))
    assert any(issue.get('resource') == PEER and issue.get('attribute') == 'peer_vpc_id'
               and issue['status'] == 'UNKNOWN' for issue in graph['issues'])


def test_same_vpc_peering_conflict_is_visible_without_connected_sides():
    graph = graph_for(hcl_app(HCL.replace(b'peer_vpc_id = aws_vpc.second.id',
                                          b'peer_vpc_id = aws_vpc.first.id')))['network_graph']
    assert not any(source == PEER for source, _, _ in service_edges(graph))
    assert any(issue.get('resource') == PEER and issue['code'] == 'CONFLICTING_SERVICE_TOPOLOGY_LINK'
               for issue in graph['issues'])


def test_mixed_eks_subnets_have_no_invented_single_vpc():
    source = HCL.replace(b'subnet_ids = [aws_subnet.nodes.id]',
                         b'subnet_ids = [aws_subnet.nodes.id, aws_subnet.extra.id]')
    source += b'''
resource "aws_subnet" "extra" {
  vpc_id = aws_vpc.second.id
  cidr_block = "10.2.1.0/24"
}
'''
    graph = graph_for(hcl_app(source))['network_graph']
    assert (CLUSTER, 'aws_subnet.extra', 'eks_subnet') in service_edges(graph)
    assert not any(e['relation'] == 'contains' and e['target'] in {CLUSTER, NODES}
                   for e in graph['edges'])
    assert {issue['resource'] for issue in graph['issues']
            if issue['code'] == 'UNRESOLVED_SERVICE_TOPOLOGY_VPC'} == {CLUSTER, NODES}


@pytest.mark.parametrize('masked', [False, True], ids=['planned', 'masked'])
def test_plan_only_displays_unmasked_typed_links(masked):
    rows = [
        row('aws_vpc', 'first', {'id': 'vpc-candidate-first', 'cidr_block': '10.1.0.0/16'}),
        row('aws_vpc', 'second', {'id': 'vpc-candidate-second', 'cidr_block': '10.2.0.0/16'}),
        row('aws_subnet', 'nodes', {'id': 'subnet-candidate-nodes', 'vpc_id': 'vpc-candidate-first'}),
        row('aws_vpc_peering_connection', 'link',
            {'vpc_id': 'vpc-candidate-first', 'peer_vpc_id': 'vpc-candidate-second'}),
        row('aws_eks_cluster', 'main',
            {'name': 'cluster-candidate', 'vpc_config': [{'subnet_ids': ['subnet-candidate-nodes']}]}),
        row('aws_eks_node_group', 'nodes',
            {'cluster_name': 'cluster-candidate', 'subnet_ids': ['subnet-candidate-nodes']}),
    ]
    document = plan(rows)
    if masked:
        document['resource_changes'][3]['change']['after_unknown']['peer_vpc_id'] = True
        document['resource_changes'][4]['change']['after_sensitive']['vpc_config'] = True
    app = AnalysisApp(*load_plan(raw(document)))
    graph = graph_for(app)['network_graph']
    links = service_edges(graph)
    assert (PEER, LEFT_VPC, 'peering_requester') in links
    assert ((PEER, RIGHT_VPC, 'peering_accepter') in links) is not masked
    assert ((CLUSTER, SUBNET, 'eks_subnet') in links) is not masked
    assert (NODES, CLUSTER, 'eks_cluster') in links
    assert b'vpc-candidate-second' not in app.html
    assert b'subnet-candidate-nodes' not in app.html
    assert not any(node['synthetic'] for node in graph['nodes'])
