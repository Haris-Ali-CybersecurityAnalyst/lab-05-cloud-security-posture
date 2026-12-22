"""Run the original scanner on the recorded settings and compare the findings."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
INPUTS = ("resources", "nsg", "storage", "keyvault", "vm", "ai-service")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("stage", "rate"), [("baseline", 37.04), ("remediated", 83.87), ("final", 96.77)]
)
def test_original_scanner_gives_the_recorded_findings(tmp_path, stage, rate):
    recorded = ROOT / "evidence" / stage
    settings = tmp_path / "lab05-defender-cloud"
    settings.mkdir()
    for name in INPUTS:
        shutil.copy(recorded / f"{name}.json", settings)

    subprocess.run(
        [sys.executable, str(ROOT / "original" / "cspm_scanner.py")], cwd=tmp_path, check=True
    )

    assert read(tmp_path / "evidence/cspm-findings.json") == read(recorded / "cspm-findings.json")
    summary = read(tmp_path / "evidence/cspm-summary.json")
    expected = read(recorded / "cspm-summary.json")
    del summary["Timestamp"], expected["Timestamp"]
    assert summary == expected
    assert summary["CustomPassRatePercent"] == rate


def test_pass_rate_without_tag_checks():
    def rate(stage):
        status = [
            f["Status"]
            for f in read(ROOT / "evidence" / stage / "cspm-findings.json")
            if f["ControlID"] != "GOV-01"
        ]
        return round(100 * status.count("PASS") / (status.count("PASS") + status.count("FAIL")), 2)

    assert (rate("baseline"), rate("final")) == (81.82, 90.91)
