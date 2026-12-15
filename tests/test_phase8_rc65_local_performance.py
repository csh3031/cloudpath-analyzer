"""Deterministic inputs and evidence contracts for the Phase 8 performance runner."""

import base64
from hashlib import sha256
from io import BytesIO
from os import getpid
from zipfile import ZipFile

import pytest

from scripts.phase8_local_performance import ROOT, SIZES, project_zip, summarize, upload_body, rss_tree_kib
from scripts.serve_cloudpath import load_web_app


SAMPLE = (ROOT/'samples/terraform/session_demo.tf').read_bytes()


@pytest.mark.parametrize('label,count', SIZES)
def test_project_has_expected_resources_and_distinct_identity(label, count):
    raw = project_zip(SAMPLE, count)
    assert sha256(raw).digest() == sha256(project_zip(SAMPLE, count)).digest()
    with ZipFile(BytesIO(raw)) as archive:
        assert archive.namelist() == ['main.tf']
        assert archive.read('main.tf').count(b'\nresource "') == count
    body = upload_body({'input_identity': 'sample'}, raw)
    assert body['root'] == '.' and body['input_identity'] == 'sample'
    assert base64.b64decode(body['files'][0]['content_base64'], validate=True) == raw
    app = load_web_app(body['files'], root=body['root'])
    assert app.snapshot['resource_count'] == count
    assert app.identity.startswith('sha256-hcl-project-v1:')
    assert {item['ip'] for item in app.endpoints} == {'10.0.1.10','10.0.2.20'}


@pytest.mark.parametrize('count', [14, 302])
def test_generation_rejects_unneeded_profiles(count):
    with pytest.raises(ValueError, match='합성 리소스 범위'):
        project_zip(SAMPLE, count)


def test_over_limit_only_probes_existing_product_limit():
    body = upload_body({'input_identity': 'sample'}, project_zip(SAMPLE, 301))
    with pytest.raises(ValueError, match='resource limit: 300'):
        load_web_app(body['files'], root=body['root'])


def test_timing_stats_unordered_and_small_sample_percentile():
    assert summarize([8, 3, 100, 1, 5]) == dict(count=5, median_ms=5, p95_ms=100, max_ms=100)
    with pytest.raises(ValueError, match='반복 계측 개수'):
        summarize([1,2])


def test_rss_handles_a_process_that_has_already_exited():
    assert rss_tree_kib(getpid()) > 0
    assert rss_tree_kib(2147483647) == 0
