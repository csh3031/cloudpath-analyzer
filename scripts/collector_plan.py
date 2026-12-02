"""Offline Collector plan contract. No network, credentials, filesystem or dispatch.

The approval receipt is a local consistency record, NOT authenticated consent.
All inputs to this module are hypothetical. No live adapter is exposed.
"""
import hashlib
import json
import re

SCHEMA = "cloudpath-collector-mock-plan-v1"
RECEIPT = "cloudpath-collector-mock-approval-v1"
# Initial bounded single-VPC EC2 scope; not a verified IAM policy.
OPERATIONS = (
    "describe-vpcs", "describe-subnets", "describe-route-tables",
    "describe-internet-gateways", "describe-nat-gateways",
    "describe-security-groups", "describe-network-acls",
    "describe-instances", "describe-network-interfaces",
)
PLAN_FIELDS = frozenset(("schema", "mode", "account", "partition", "region",
                         "vpc_id", "operations", "max_attempts", "expires_at"))
RECEIPT_FIELDS = frozenset(("schema", "mode", "plan_sha256", "approved_at", "expires_at"))
MAX_ATTEMPTS = 90
MAX_APPROVAL_SECONDS = 900
MAX_EPOCH = 253402300799


class PlanError(ValueError):
    """Fixed error codes only; never echo supplied input."""


def _require(condition, code):
    if not condition:
        raise PlanError(code)


def _shape(value, fields, code):
    _require(type(value) is dict and len(value) == len(fields)
             and all(type(k) is str and k in fields for k in value), code)


def _match(value, pattern):
    return type(value) is str and len(value) <= 128 and re.fullmatch(pattern, value) is not None


def _epoch(value):
    return type(value) is int and 0 <= value <= MAX_EPOCH


def validate_plan(plan):
    """Return a fresh canonical dict; no mutable references to caller input."""
    _shape(plan, PLAN_FIELDS, "INVALID_PLAN_FIELDS")
    _require(type(plan["schema"]) is str and plan["schema"] == SCHEMA
             and type(plan["mode"]) is str and plan["mode"] == "MOCK_ONLY", "INVALID_MODE")
    _require(type(plan["partition"]) is str and plan["partition"] == "aws", "INVALID_PARTITION")
    _require(_match(plan["account"], r"[0-9]{12}"), "INVALID_ACCOUNT")
    # Syntax only; this does not verify region existence or endpoint ownership.
    _require(_match(plan["region"], r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+")
             and not plan["region"].startswith(("cn-", "us-gov-", "us-iso", "eu-isoe-")),
             "INVALID_REGION")
    _require(_match(plan["vpc_id"], r"vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})"), "INVALID_VPC")
    ops = plan["operations"]
    _require(type(ops) is list and 1 <= len(ops) <= len(OPERATIONS)
             and all(type(op) is str and op in OPERATIONS for op in ops), "INVALID_OPERATIONS")
    _require(len(set(ops)) == len(ops), "DUPLICATE_OPERATION")
    _require(type(plan["max_attempts"]) is int and len(ops) <= plan["max_attempts"]
             <= MAX_ATTEMPTS, "INVALID_BUDGET")
    _require(_epoch(plan["expires_at"]), "INVALID_EXPIRY")
    return {**plan, "operations": list(ops)}


def plan_digest(plan):
    canonical = json.dumps(validate_plan(plan), sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True, allow_nan=False).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def record_mock_approval(plan, confirmed_digest, now):
    """Explicit digest confirmation, not an authentication or live authorization mechanism."""
    p = validate_plan(plan)
    digest = plan_digest(p)
    _require(type(confirmed_digest) is str and confirmed_digest == digest, "PLAN_NOT_CONFIRMED")
    _require(_epoch(now) and 0 < p["expires_at"] - now <= MAX_APPROVAL_SECONDS, "INVALID_APPROVAL_TIME")
    return {"schema": RECEIPT, "mode": "MOCK_ONLY", "plan_sha256": digest,
            "approved_at": now, "expires_at": p["expires_at"]}


def check_mock_candidate(plan, receipt, identity, now, *, cancelled, attempts_used, operation):
    """Evaluate one hypothetical next operation. Never sends or authorizes a real request.

    The caller-supplied clock, cancellation, counter and identity are synthetic evidence.
    No durable anti-replay, verified identity, real cancellation or attempt accounting here.
    """
    p = validate_plan(plan)
    _shape(receipt, RECEIPT_FIELDS, "INVALID_RECEIPT_FIELDS")
    _require(type(receipt["schema"]) is str and receipt["schema"] == RECEIPT
             and type(receipt["mode"]) is str and receipt["mode"] == "MOCK_ONLY", "INVALID_RECEIPT_MODE")
    _require(type(receipt["plan_sha256"]) is str and receipt["plan_sha256"] == plan_digest(p),
             "PLAN_CHANGED")
    _require(_epoch(now) and _epoch(receipt["approved_at"]) and _epoch(receipt["expires_at"])
             and receipt["expires_at"] == p["expires_at"]
             and receipt["approved_at"] <= now < p["expires_at"]
             and 0 < p["expires_at"] - receipt["approved_at"] <= MAX_APPROVAL_SECONDS,
             "APPROVAL_EXPIRED_OR_INVALID")
    _require(cancelled is False, "CANCELLED_OR_INVALID")
    _shape(identity, frozenset(("mode", "account", "partition", "region")), "INVALID_IDENTITY_FIELDS")
    _require(type(identity["mode"]) is str and identity["mode"] == "MOCK_ONLY"
             and all(type(identity[k]) is str and identity[k] == p[k]
                     for k in ("account", "partition", "region")), "SCOPE_MISMATCH")
    _require(type(attempts_used) is int and 0 <= attempts_used < p["max_attempts"], "BUDGET_EXHAUSTED_OR_INVALID")
    _require(type(operation) is str and operation in p["operations"], "OPERATION_NOT_APPROVED")
    return {"status": "MOCK_CANDIDATE_ONLY", "actual_dispatch": False,
            "security_measurements": "NOT_PERFORMED"}
