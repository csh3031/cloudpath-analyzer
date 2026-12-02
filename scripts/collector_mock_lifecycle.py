"""Read-only synthetic lifecycle assessment; no automatic deletion or live AWS.

The caller supplies a synthetic clock and retention choice. Results are advisory
only, not authenticated retention records, a trusted clock, or delete approval.
"""
import os
import re

from scripts.collector_mock_store import _platform, _open_root, StoreError
from scripts.collector_mock_delete import preview_mock_delete, DeleteError
from scripts.collector_plan import _epoch


class LifecycleError(ValueError):
    """Fixed codes only."""


def _run_id(run_name):
    if type(run_name) is not str or re.fullmatch(r"mock-[0-9a-f]{32}", run_name) is None:
        raise LifecycleError("INVALID_RUN_ID")


def inspect_mock_run(output_root, run_name):
    """One explicit managed run; absence is not proof of deletion or erasure.

    No listing of unrelated paths, recursion, writes, or confirmation digest in
    the result. Use only a trusted root with no concurrent same-UID writers.
    """
    _run_id(run_name)
    fd = None
    status = "UNKNOWN"
    try:
        _platform()
        fd = _open_root(output_root)
        try:
            os.stat(run_name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            status = "PATH_ABSENT"
        else:
            # Reuse the existing bounded layout and manifest checks.
            # A changed root or run is outside the trusted-caller precondition.
            preview_mock_delete(output_root, run_name)
            status = "COMPLETE_LAYOUT_VERIFIED"
    except (OSError, StoreError, DeleteError):
        status = "UNKNOWN"
    finally:
        if fd is not None:
            os.close(fd)
    return {"mode": "MOCK_ONLY", "status": status,
            "media_sanitization": "NOT_PERFORMED", "external_copies": "NOT_VERIFIED",
            "security_measurements": "NOT_PERFORMED"}


def retention_review(*, policy=None, now, session_ended, expires_at=None):
    """Evaluate a hypothetical retention choice; never mutates a run.

    Default is session-only. Timed and persistent are explicit choices.
    An elapsed policy only requests review; deletion still requires the
    existing per-run preview and explicit confirmation.
    """
    if not _epoch(now) or type(session_ended) is not bool:
        raise LifecycleError("INVALID_REVIEW_CONTEXT")
    if policy is None:
        policy = "SESSION_ONLY"
    if type(policy) is not str or policy not in ("SESSION_ONLY", "TIMED", "PERSISTENT"):
        raise LifecycleError("INVALID_RETENTION_POLICY")
    if policy == "TIMED":
        if not _epoch(expires_at):
            raise LifecycleError("INVALID_RETENTION_EXPIRY")
        due = now >= expires_at
    else:
        if expires_at is not None:
            raise LifecycleError("UNEXPECTED_RETENTION_EXPIRY")
        due = policy == "SESSION_ONLY" and session_ended
    return {"mode": "MOCK_ONLY", "policy": policy,
            "decision": "REVIEW_DELETE" if due else "RETAIN",
            "automatic_delete": False, "clock": "SYNTHETIC",
            "security_measurements": "NOT_PERFORMED"}


def assess_mock_lifecycle(output_root, run_name, *, policy=None, now,
                          session_ended, expires_at=None):
    """Combine storage status and retention review without deleting anything."""
    review = retention_review(policy=policy, now=now, session_ended=session_ended,
                              expires_at=expires_at)
    state = inspect_mock_run(output_root, run_name)
    if state["status"] == "UNKNOWN":
        action = "INSPECT_MANUALLY"
    elif state["status"] == "PATH_ABSENT":
        action = "NO_MANAGED_PATH_OBSERVED"
    else:
        action = ("EXPLICIT_DELETE_PREVIEW_REQUIRED"
                  if review["decision"] == "REVIEW_DELETE" else "RETAIN")
    return {"mode": "MOCK_ONLY", "storage": state, "retention": review,
            "action": action, "automatic_delete": False}
