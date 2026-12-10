"""Carry the existing synthetic parser fixture into spawned HTTP test workers."""

import json
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from scripts import serve_cloudpath


run_analysis = serve_cloudpath.run_analysis
prepare_upload = serve_cloudpath.prepare_upload


def run_with_synthetic_parser(app, body, *, path):
    with patch.dict(sys.modules, {'hcl2': SimpleNamespace(loads=json.loads)}):
        return run_analysis(app, body, path=path)


@pytest.fixture
def spawned_synthetic_parser(monkeypatch):
    monkeypatch.setattr(serve_cloudpath, 'run_analysis', run_with_synthetic_parser)


def prepare_with_synthetic_parser(app, body):
    with patch.dict(sys.modules, {'hcl2': SimpleNamespace(loads=json.loads)}):
        return prepare_upload(app, body)
