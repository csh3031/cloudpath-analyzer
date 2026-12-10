"""Use the Workspace route from the existing Endpoint viewer."""
from test_phase8_rc52_navigation import Navigation, read


def test_endpoint_page_links_return_to_workspace():
    nav = Navigation(read('endpoint_viewer.html')).areas['VPC Endpoint 화면 이동']
    links = [attributes['href'] for tag, attributes in nav if tag == 'a']
    assert links == ['/workspace', '/', '/rds', '/workloads', '/elb', '/peering', '/tgw']
