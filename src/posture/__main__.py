"""Command line entry point.

PYTHONPATH=src python -m posture --inventory examples/inventory.json
PYTHONPATH=src python -m posture --live --json report.json
"""

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from .collect import collect
from .model import Status
from .scanner import scan, summarise

ORDER = {Status.FAIL: 0, Status.UNKNOWN: 1, Status.PASS: 2}


def main() -> int:
    parser = argparse.ArgumentParser(prog="posture", description="Azure posture scanner")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--inventory", type=Path, help="scan a saved inventory file")
    source.add_argument("--live", action="store_true", help="scan the current subscription")
    parser.add_argument("--json", type=Path, help="write the full report to this file")
    args = parser.parse_args()

    inventory = collect() if args.live else json.loads(args.inventory.read_text())
    findings = sorted(scan(inventory), key=lambda f: (ORDER[f.status], f.control))
    summary = summarise(findings)

    for f in findings:
        print(f"{f.status.upper():<8} {f.severity:<7} {f.control}  {f.resource:<20} {f.title}")
        if f.status is Status.FAIL:
            print(f"{'':17}Fix: {f.remediation}")
    print("\n" + "  ".join(f"{key}={value}" for key, value in summary.items()))

    if args.json:
        report = {"summary": summary, "findings": [asdict(f) for f in findings]}
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    return 1 if summary["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
