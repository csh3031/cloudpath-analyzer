"""Offline historical H2f.5n isolated counter evidence check.
Checks local evidence consistency, not authenticity or final security approval.
No product execution, extraction, network, or credential access.
"""
import hashlib
import io
import json
import sys
import zipfile
import zlib
from pathlib import Path

SCRIPT_SHA256 = "0e1805beb425062e10ca6e0d6f9d02ace68798a01c493c7b75e9eb8c6275c683"
QA_SHA256 = "64261d24b800ffb73743cd3a156f0ab5692c9d7091e748bc17d77e6ed6b877bf"
MAX_BYTES = 65536
NAMES = {"console.log", "summary.json", "SHA256SUMS"}
COUNTERS = {"rx_bytes": 212, "rx_packets": 4, "tx_bytes": 212, "tx_packets": 4}


class EvidenceError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise EvidenceError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, "DUPLICATE_JSON_KEY")
        result[k] = v
    return result


def decode(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=lambda _: require(False, "INVALID_JSON_CONSTANT"))


def validate_report(data):
    """Accept only the historical v2 QA report shape and exact counter sample."""
    require(type(data) is bytes and 0 < len(data) <= MAX_BYTES, "ZIP_SIZE")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries = z.infolist()
            require(len(entries) == 3 and {x.filename for x in entries} == NAMES, "ZIP_MEMBERS")
            require(all(not x.is_dir() and 0 < x.file_size <= MAX_BYTES for x in entries)
                    and sum(x.file_size for x in entries) <= MAX_BYTES, "ZIP_MEMBER_SIZE")
            files = {x.filename: z.read(x) for x in entries}
        checks = files["SHA256SUMS"].decode("ascii").splitlines()
        expected = {sha(files[n]) + "  " + n for n in ("console.log", "summary.json")}
        require(len(checks) == 2 and set(checks) == expected, "REPORT_HASH")
        summary = decode(files["summary.json"])
        report = decode(files["console.log"])
        require(type(summary) is dict and type(report) is dict, "REPORT_TYPE")
        require(summary.get("schema") == "cloudpath-local-command-report-v1"
                and summary.get("status") == "EXIT_ZERO"
                and type(summary.get("returncode")) is int and summary["returncode"] == 0
                and summary.get("interrupted_signals") == []
                and "wrapper_error" in summary and summary["wrapper_error"] is None, "WRAPPER_STATUS")
        require(summary.get("script_sha256_before") == summary.get("script_sha256_after") == SCRIPT_SHA256,
                "SCRIPT_HASH")
        require(summary.get("console_sha256") == sha(files["console.log"])
                and type(summary.get("console_bytes")) is int
                and summary["console_bytes"] == len(files["console.log"]), "CONSOLE_LINK")
        require(report.get("schema") == "cloudpath-h2f5n-isolated-qa-v2"
                and report.get("status") == "ISOLATED_COUNTER_CALIBRATION_PASS"
                and report.get("product_gate") == "OPEN"
                and "reason" in report and report["reason"] is None, "QA_STATUS")
        require(report.get("diagnostic_sha256") == QA_SHA256, "QA_HASH")
        for key in ("actual_aws", "host_admin_requested", "product_code_executed"):
            require(report.get(key) is False, "SCOPE_FLAG")
        for key in ("host_uid_unchanged", "namespace_net_admin", "namespace_separate", "single_uid_mapping"):
            require(report.get(key) is True, "BOUNDARY_FLAG")
        for key in ("source_before", "source_after"):
            require(type(report.get(key)) is int and report[key] == 675, "SOURCE_COUNT")
        require(report.get("traffic_scope") == "disposable namespace IPv4 loopback only", "TRAFFIC_SCOPE")
        sample = report.get("sample")
        require(type(sample) is dict and set(sample) == {"before", "after", "delta", "synthetic_datagrams"},
                "SAMPLE_SHAPE")
        require(type(sample["synthetic_datagrams"]) is int and sample["synthetic_datagrams"] == 4, "DATAGRAM_COUNT")
        for key, target in (("before", dict.fromkeys(COUNTERS, 0)), ("after", COUNTERS), ("delta", COUNTERS)):
            value = sample[key]
            require(type(value) is dict and set(value) == set(target)
                    and all(type(v) is int for v in value.values()) and value == target, "COUNTER_SAMPLE")
        return {"status": "HISTORICAL_COUNTER_EVIDENCE_CONSISTENT",
                "report_sha256": sha(data), "product_gate": "OPEN",
                "scope": "local evidence consistency only"}
    except EvidenceError:
        raise
    except (ValueError, TypeError, KeyError, OSError, RuntimeError, NotImplementedError, zipfile.BadZipFile, RecursionError, EOFError, zlib.error):
        raise EvidenceError("INVALID_REPORT") from None


def main():
    if len(sys.argv) != 2:
        print("Usage: python -m scripts.collector_counter_evidence REPORT.zip")
        return 2
    try:
        with Path(sys.argv[1]).open("rb") as f:
            data = f.read(MAX_BYTES + 1)
        print(json.dumps(validate_report(data), sort_keys=True))
        return 0
    except (OSError, EvidenceError) as exc:
        reason = str(exc) if isinstance(exc, EvidenceError) else "READ_FAILED"
        print(json.dumps({"status": "NOT_VERIFIED", "reason": reason, "product_gate": "OPEN"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
