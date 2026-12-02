import json
import os
import subprocess
import sys

import pytest
from scripts import collector_mock_lifecycle as lifecycle
from scripts import collector_mock_delete as deletion
from scripts import collect_aws_inventory as legacy
from test_collector_mock_store import save
from test_aws_inventory import fixture, raw, OPERATIONS, V
from types import SimpleNamespace


@pytest.fixture
def saved(tmp_path):
    root = tmp_path / "output"
    root.mkdir(mode=0o700)
    return root, save(root)


def snapshot(run):
    return {str(p.relative_to(run)): p.read_bytes()
            for p in run.rglob("*") if p.is_file()}


def test_complete_inspection_is_read_only(saved):
    root, run = saved
    before = snapshot(run)
    result = lifecycle.inspect_mock_run(root, run.name)
    assert result["status"] == "COMPLETE_LAYOUT_VERIFIED"
    assert "confirmation_private" not in result
    assert run.name not in json.dumps(result)
    assert snapshot(run) == before


def test_absence_not_erasure(saved):
    root, run = saved
    deletion.delete_mock_run(root, run.name,
                             deletion.preview_mock_delete(root, run.name)["confirmation_private"])
    result = lifecycle.inspect_mock_run(root, run.name)
    assert result == {"mode": "MOCK_ONLY", "status": "PATH_ABSENT",
                      "media_sanitization": "NOT_PERFORMED",
                      "external_copies": "NOT_VERIFIED",
                      "security_measurements": "NOT_PERFORMED"}


@pytest.mark.parametrize("relative", ["mock-write-complete.json", "private/manifest.json", "audit/mock-audit.json"])
def test_incomplete_is_unknown(saved, relative):
    root, run = saved
    (run / relative).unlink()
    assert lifecycle.inspect_mock_run(root, run.name)["status"] == "UNKNOWN"
    assert run.exists()


def test_unexpected_file_is_unknown(saved):
    root, run = saved
    (run / "extra").write_bytes(b"KEEP")
    assert lifecycle.inspect_mock_run(root, run.name)["status"] == "UNKNOWN"
    assert (run / "extra").read_bytes() == b"KEEP"


def test_tampered_manifest_is_unknown(saved):
    root, run = saved
    (run / "audit/manifest.json").write_bytes(b"{}")
    assert lifecycle.inspect_mock_run(root, run.name)["status"] == "UNKNOWN"


def test_symlink_is_not_followed(saved):
    root, run = saved
    link = root / ("mock-" + "a" * 32)
    link.symlink_to(run, target_is_directory=True)
    assert lifecycle.inspect_mock_run(root, link.name)["status"] == "UNKNOWN"
    assert run.exists()


def test_hardlink_is_unknown(saved, tmp_path):
    root, run = saved
    original = run / "private/mock-private.json"
    outside = tmp_path / "keep"
    os.link(original, outside)
    assert lifecycle.inspect_mock_run(root, run.name)["status"] == "UNKNOWN"
    assert outside.read_bytes() == original.read_bytes()


def test_missing_root_not_absence(saved):
    root, run = saved
    assert lifecycle.inspect_mock_run(root / "missing", run.name)["status"] == "UNKNOWN"


@pytest.mark.parametrize("name", [None, "..", "/tmp", "mock-x", "mock-"+"A"*32])
def test_bad_run_id(saved, name):
    root, run = saved
    with pytest.raises(lifecycle.LifecycleError, match="^INVALID_RUN_ID$"):
        lifecycle.inspect_mock_run(root, name)


@pytest.mark.parametrize("policy,now,ended,expiry,expected", [
    (None, 100, False, None, "RETAIN"),
    (None, 100, True, None, "REVIEW_DELETE"),
    ("SESSION_ONLY", 100, True, None, "REVIEW_DELETE"),
    ("TIMED", 99, False, 100, "RETAIN"),
    ("TIMED", 100, False, 100, "REVIEW_DELETE"),
    ("TIMED", 101, False, 100, "REVIEW_DELETE"),
    ("TIMED", 99, True, 100, "RETAIN"),
    ("PERSISTENT", 100, True, None, "RETAIN"),
])
def test_retention_choices(policy, now, ended, expiry, expected):
    result = lifecycle.retention_review(policy=policy, now=now,
                                        session_ended=ended, expires_at=expiry)
    assert result["decision"] == expected
    assert result["automatic_delete"] is False
    assert result["clock"] == "SYNTHETIC"


@pytest.mark.parametrize("policy,now,ended,expiry,code", [
    ("BAD", 100, False, None, "INVALID_RETENTION_POLICY"),
    ([], 100, False, None, "INVALID_RETENTION_POLICY"),
    (None, True, False, None, "INVALID_REVIEW_CONTEXT"),
    (None, -1, False, None, "INVALID_REVIEW_CONTEXT"),
    (None, 100, 1, None, "INVALID_REVIEW_CONTEXT"),
    ("TIMED", 100, False, None, "INVALID_RETENTION_EXPIRY"),
    ("TIMED", 100, False, True, "INVALID_RETENTION_EXPIRY"),
    ("TIMED", 100, False, -1, "INVALID_RETENTION_EXPIRY"),
    ("SESSION_ONLY", 100, False, 110, "UNEXPECTED_RETENTION_EXPIRY"),
    ("PERSISTENT", 100, False, 110, "UNEXPECTED_RETENTION_EXPIRY"),
])
def test_invalid_retention(policy, now, ended, expiry, code):
    with pytest.raises(lifecycle.LifecycleError, match="^"+code+"$"):
        lifecycle.retention_review(policy=policy, now=now, session_ended=ended, expires_at=expiry)


def test_review_never_deletes(saved):
    root, run = saved
    before = snapshot(run)
    result = lifecycle.assess_mock_lifecycle(root, run.name, now=100, session_ended=True)
    assert result["action"] == "EXPLICIT_DELETE_PREVIEW_REQUIRED"
    assert result["automatic_delete"] is False
    assert snapshot(run) == before


def test_review_retain(saved):
    root, run = saved
    assert lifecycle.assess_mock_lifecycle(root, run.name, now=100, session_ended=False)["action"] == "RETAIN"


def test_review_unknown(saved):
    root, run = saved
    (run / "mock-write-complete.json").unlink()
    assert lifecycle.assess_mock_lifecycle(root, run.name, now=100, session_ended=True)["action"] == "INSPECT_MANUALLY"
    assert run.exists()


def test_review_absence(saved):
    root, run = saved
    assert lifecycle.assess_mock_lifecycle(root, "mock-"+"b"*32, now=100, session_ended=True)["action"] == "NO_MANAGED_PATH_OBSERVED"


def test_legacy_default_blocked(monkeypatch):
    def no_process(*a, **kw):
        pytest.fail("unexpected process")
    monkeypatch.setattr(legacy.subprocess, "run", no_process)
    with pytest.raises(ValueError, match="^LEGACY_LIVE_COLLECTION_DISABLED$"):
        legacy.collect("us-east-1", V)


def test_legacy_explicit_subprocess_blocked():
    with pytest.raises(ValueError, match="^LEGACY_LIVE_COLLECTION_DISABLED$"):
        legacy.collect("us-east-1", V, run=subprocess.run)


def test_legacy_cli_blocked(tmp_path):
    output = tmp_path / "no-output.json"
    p = subprocess.run([sys.executable, "-B", str(legacy.__file__), "--region",
                        "us-east-1", "--vpc-id", V, "--output", str(output)],
                       capture_output=True, text=True, timeout=15,
                       env={"PATH": os.environ.get("PATH", "")})
    assert p.returncode != 0 and "LEGACY_LIVE_COLLECTION_DISABLED" in p.stderr
    assert not output.exists()


def test_legacy_fixture_env_does_not_inherit(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "SYNTHETIC_NOT_A_CREDENTIAL")
    d = fixture()
    calls = []
    def run(cmd, **kw):
        calls.append(cmd[2])
        assert kw["env"] == {"AWS_PAGER": "", "AWS_EC2_METADATA_DISABLED": "true"}
        key, _ = OPERATIONS[cmd[2]]
        return SimpleNamespace(stdout=raw({key: d["inventory"][key]}))
    result = legacy.collect("us-east-1", V, run=run)
    assert len(calls) == 9 and b"SYNTHETIC_NOT_A_CREDENTIAL" not in result
