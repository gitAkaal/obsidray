"""Hostile and broken scanner output: nothing hangs, and nothing is lost without a warning."""

import json
from time import perf_counter

from obsidray.pipeline import BuildOptions, build_report


def build(tmp_path, data):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return build_report(BuildOptions(inputs=(path,)))


def test_security_hub_finding_without_resources_is_reported(tmp_path):
    record = {
        "SchemaVersion": "2018-10-08",
        "ProductArn": "arn:aws:securityhub:eu-west-1::product/aws/securityhub",
        "GeneratorId": "security-control/S3.8",
        "Title": "S3 buckets should block public access",
        "Compliance": {"Status": "FAILED", "SecurityControlId": "S3.8"},
        "Resources": [{"Type": "AwsS3Bucket", "Id": "arn:aws:s3:::logs"}],
    }
    report = build(tmp_path, {"Findings": [record, record | {"Resources": []}]})
    assert report.totals.findings == 1
    [warning] = report.warnings
    assert "skipped 1 record" in warning
    assert "Resources is empty" in warning


def test_generic_finding_with_endless_effort_is_reported(tmp_path):
    row = {
        "platform": "aws",
        "check_id": "root_mfa",
        "title": "Root MFA",
        "severity": "high",
        "status": "fail",
    }
    report = build(tmp_path, [row, row | {"check_id": "x", "effort_hours": "inf"}])
    assert report.totals.findings == 1
    [warning] = report.warnings
    assert "effort_hours" in warning


def test_scuba_text_full_of_open_brackets_is_read_quickly(tmp_path):
    control = {
        "Control ID": "MS.AAD.1.1v1",
        "Requirement": "Legacy authentication SHALL be blocked",
        "Result": "Fail",
        "Criticality": "Shall",
        "Details": "<" * 200_000,
    }
    group = {"GroupName": "Legacy", "Controls": [control]}
    data = {"MetaData": {"TenantId": "t"}, "Results": {"AAD": [group]}}
    start = perf_counter()
    report = build(tmp_path, data)
    assert report.totals.failed == 1
    assert perf_counter() - start < 5
