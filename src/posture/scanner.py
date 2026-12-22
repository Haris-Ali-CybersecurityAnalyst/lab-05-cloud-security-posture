"""Evaluate an inventory and calculate a pass rate that hides nothing."""

from collections import Counter
from collections.abc import Iterable

from .controls import CONTROLS
from .model import Finding, Status

_STATUS = {True: Status.PASS, False: Status.FAIL, None: Status.UNKNOWN}


def scan(inventory: Iterable[dict]) -> list[Finding]:
    findings = []
    for resource in inventory:
        for control in CONTROLS:
            if resource["type"].lower() != control.resource_type:
                continue
            findings.append(Finding(
                control.id, control.title, control.domain, control.severity,
                resource["name"], _STATUS[control.check(resource)], control.remediation,
            ))
    return findings


def summarise(findings: list[Finding]) -> dict:
    """Pass rate = passed / (passed + failed). Unknown checks are reported beside it."""
    counts = Counter(f.status for f in findings)
    passed, failed = counts[Status.PASS], counts[Status.FAIL]
    decided = passed + failed
    return {
        "checks": len(findings),
        "passed": passed,
        "failed": failed,
        "unknown": counts[Status.UNKNOWN],
        "pass_rate_percent": round(100 * passed / decided, 2) if decided else None,
    }
