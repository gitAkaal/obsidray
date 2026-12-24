"""Several reports in one run, odd file names and implausible totals."""

import json
import os
import sys

import pytest
from typer.testing import CliRunner

from obsidray.cli import app
from obsidray.pipeline import BuildOptions, build_report

ROW = {"platform": "aws", "check_id": "root-mfa", "title": "Root MFA", "status": "fail"}
ROW_2 = ROW | {"check_id": "key-age", "title": "Old access keys"}


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def build(*inputs):
    return build_report(BuildOptions(inputs=inputs))


def checkov(root):
    check = {
        "check_id": "CKV_AWS_19",
        "check_name": "Bucket is encrypted",
        "file_path": "/main.tf",
        "file_abs_path": f"{root}/main.tf",
        "resource": "aws_s3_bucket.logs",
        "severity": "HIGH",
    }
    results = {"passed_checks": [], "failed_checks": [check]}
    return {"check_type": "terraform", "results": results}


def test_checkov_keeps_the_same_resource_of_two_repositories_apart(tmp_path):
    shop = write(tmp_path / "shop.json", checkov("/home/alice/shop"))
    bank = write(tmp_path / "bank.json", checkov("/home/alice/bank"))
    report = build(shop, bank)
    assert (report.totals.failed, report.warnings) == (2, ())
    [action] = report.roadmap
    assert action.affected_count == 2
    assert "alice" not in report.model_dump_json()


def test_findings_repeated_in_another_file_are_reported(tmp_path):
    first = write(tmp_path / "1.json", checkov("/tf"))
    second = write(tmp_path / "2.json", checkov("/tf"))
    report = build(first, second)
    assert report.totals.failed == 1
    [warning] = report.warnings
    assert warning.startswith("2.json: 1 finding was already in another file")


def test_findings_repeated_inside_one_file_need_no_warning(tmp_path):
    assert build(write(tmp_path / "scan.json", [ROW, ROW, ROW_2])).warnings == ()


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux allows such a file name")
@pytest.mark.parametrize("content", [[ROW], {"name": "shop"}], ids=["scan", "unknown"])
def test_file_name_that_is_not_utf_8(tmp_path, content):
    write(tmp_path / os.fsdecode(b"caf\xe9.json"), content)
    write(tmp_path / "good.json", [ROW_2])
    result = CliRunner().invoke(app, ["build", str(tmp_path), "--out", str(tmp_path / "out")])
    assert result.exit_code == 0, result.output
    assert "caf?.json" in (tmp_path / "out" / "roadmap.json").read_text(encoding="utf-8")


def test_scoutsuite_total_that_cannot_be_true_is_skipped(tmp_path):
    rule = {"description": "Rule", "level": "danger", "items": ["a"], "flagged_items": 1}
    findings = {"good": rule | {"checked_items": 2}, "bad": rule | {"checked_items": 10**12}}
    scan = {"provider_code": "aws", "services": {"iam": {"findings": findings}}}
    report = build(write(tmp_path / "scan.json", scan))
    assert (report.totals.findings, report.totals.failed) == (2, 1)
    [warning] = report.warnings
    assert "checked_items is too large" in warning
