"""Offline approval contract; synthetic inputs only."""
import pytest
from scripts.collector_plan import (
    OPERATIONS, SCHEMA, PlanError, validate_plan, plan_digest,
    record_mock_approval, check_mock_candidate,
)


def plan():
    return {"schema": SCHEMA, "mode": "MOCK_ONLY", "partition": "aws",
            "account": "000000000000", "region": "us-east-1",
            "vpc_id": "vpc-00000000", "operations": ["describe-vpcs", "describe-subnets"],
            "max_attempts": 3, "expires_at": 1100}


def check(p=None, receipt=None, identity=None, **kwargs):
    p = plan() if p is None else p
    receipt = record_mock_approval(p, plan_digest(p), 1000) if receipt is None else receipt
    identity = {"mode": "MOCK_ONLY", "account": p["account"], "partition": p["partition"],
                "region": p["region"]} if identity is None else identity
    options = dict(now=1001, cancelled=False, attempts_used=0, operation="describe-vpcs")
    options.update(kwargs)
    return check_mock_candidate(p, receipt, identity, **options)


def test_candidate_never_dispatches():
    assert check() == {"status": "MOCK_CANDIDATE_ONLY", "actual_dispatch": False,
                       "security_measurements": "NOT_PERFORMED"}


def test_key_order_digest_stable():
    p = plan()
    assert plan_digest(p) == plan_digest(dict(reversed(list(p.items()))))


def test_operation_order_is_bound():
    p = plan()
    h = plan_digest(p)
    p["operations"].reverse()
    assert h != plan_digest(p)


def test_plan_validation_detaches_list():
    p = plan()
    v = validate_plan(p)
    p["operations"].clear()
    assert len(v["operations"]) == 2


@pytest.mark.parametrize("key,value", [
    ("mode", "LIVE"), ("partition", "aws-cn"), ("account", 0),
    ("region", "https://example.invalid"), ("region", "cn-north-1"),
    ("vpc_id", "vpc-abc"), ("operations", []),
    ("operations", ["describe-vpcs", "describe-vpcs"]),
    ("operations", ["delete-vpc"]), ("operations", ["describe-vpcs", {}]),
    ("max_attempts", True), ("max_attempts", 1), ("max_attempts", 91),
    ("expires_at", True), ("expires_at", -1),
    ("endpoint", "https://example.invalid"), ("profile", "secret-canary"),
])
def test_invalid_plan(key, value):
    p = plan()
    p[key] = value
    with pytest.raises(PlanError) as exc:
        validate_plan(p)
    assert "secret-canary" not in str(exc.value)


def test_missing_required_field():
    p = plan()
    del p["account"]
    with pytest.raises(PlanError, match="INVALID_PLAN_FIELDS"):
        validate_plan(p)


def test_explicit_confirmation_required():
    with pytest.raises(PlanError, match="PLAN_NOT_CONFIRMED"):
        record_mock_approval(plan(), "", 1000)


@pytest.mark.parametrize("now", [1100, 1101, 199, True])
def test_invalid_approval_time(now):
    p = plan()
    with pytest.raises(PlanError, match="INVALID_APPROVAL_TIME"):
        record_mock_approval(p, plan_digest(p), now)


@pytest.mark.parametrize("key,value", [
    ("account", "111111111111"), ("region", "us-west-2"),
    ("vpc_id", "vpc-11111111"), ("max_attempts", 4),
    ("operations", ["describe-subnets", "describe-vpcs"]), ("expires_at", 1101),
])
def test_changed_plan_rejected(key, value):
    p = plan()
    receipt = record_mock_approval(p, plan_digest(p), 1000)
    p[key] = value
    with pytest.raises(PlanError, match="PLAN_CHANGED"):
        check(p, receipt)


@pytest.mark.parametrize("options,reason", [
    ({"now": 1100}, "APPROVAL_EXPIRED_OR_INVALID"),
    ({"now": 999}, "APPROVAL_EXPIRED_OR_INVALID"),
    ({"cancelled": True}, "CANCELLED_OR_INVALID"),
    ({"cancelled": 0}, "CANCELLED_OR_INVALID"),
    ({"attempts_used": 3}, "BUDGET_EXHAUSTED_OR_INVALID"),
    ({"attempts_used": -1}, "BUDGET_EXHAUSTED_OR_INVALID"),
    ({"attempts_used": False}, "BUDGET_EXHAUSTED_OR_INVALID"),
    ({"operation": "describe-instances"}, "OPERATION_NOT_APPROVED"),
    ({"operation": "delete-vpc"}, "OPERATION_NOT_APPROVED"),
])
def test_guard_denies(options, reason):
    with pytest.raises(PlanError, match=reason):
        check(**options)


@pytest.mark.parametrize("key,value", [
    ("account", "111111111111"), ("partition", "aws-cn"),
    ("region", "us-west-2"), ("mode", "LIVE"),
])
def test_identity_mismatch(key, value):
    identity = {"mode": "MOCK_ONLY", "account": "000000000000",
                "partition": "aws", "region": "us-east-1"}
    identity[key] = value
    with pytest.raises(PlanError, match="SCOPE_MISMATCH"):
        check(identity=identity)


def test_no_receipt_rejected():
    with pytest.raises(PlanError, match="INVALID_RECEIPT_FIELDS"):
        check(receipt={})


def test_receipt_mode_rejected():
    p = plan()
    r = record_mock_approval(p, plan_digest(p), 1000)
    r["mode"] = "LIVE"
    with pytest.raises(PlanError, match="INVALID_RECEIPT_MODE"):
        check(receipt=r)


def test_receipt_expiry_not_extendable():
    p = plan()
    r = record_mock_approval(p, plan_digest(p), 1000)
    r["expires_at"] += 100
    with pytest.raises(PlanError, match="APPROVAL_EXPIRED_OR_INVALID"):
        check(receipt=r)


def test_last_budget_slot_is_candidate_only():
    assert check(attempts_used=2)["actual_dispatch"] is False


def test_legacy_operation_scope_matches():
    from backend.aws.snapshot import OPERATIONS as LEGACY
    assert tuple(LEGACY) == OPERATIONS
