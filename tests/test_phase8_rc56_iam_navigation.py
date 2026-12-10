"""Preserve the links between Workspace and the two offline IAM pages."""
import pytest

from test_phase8_rc52_navigation import Navigation, read


@pytest.mark.parametrize(('page', 'sibling'), [
    ('iac_iam_viewer.html', '/iam'),
    ('iam_viewer.html', '/iac-iam'),
])
def test_iam_page_links_return_to_workspace(page, sibling):
    links = Navigation(read(page)).areas['IAM 화면 이동']
    assert [attributes['href'] for tag, attributes in links if tag == 'a'] == [
        '/workspace', '/', sibling,
    ]
