"""Service pages return to Workspace and preserve topology navigation."""
import pytest

from test_phase8_rc52_navigation import Navigation, read


@pytest.mark.parametrize('page', [
    'peering', 'tgw', 'elb', 'workload', 'rds', 's3', 'iac_service', 'iac_comparison',
])
def test_service_link_returns_to_workspace(page):
    links = Navigation(read(page + '_viewer.html')).areas['분석 화면 이동']
    destinations = [attrs['href'] for tag, attrs in links if tag == 'a']
    assert destinations.count('/workspace') == 1
    assert '/' in destinations
