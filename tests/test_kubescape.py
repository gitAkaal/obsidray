"""The Kubescape reader, on small made-up reports."""

import pytest
from test_adapters import parse, skipped

from obsidray.adapters import detect_adapter

RESOURCE_ID = "apps/v1/shop/Deployment/web"


def control(check_id="C-0016", status="failed", **changes):
    record = {
        "controlID": check_id,
        "name": "Privilege escalation is not allowed",
        "status": {"status": status},
        "rules": [{"name": "rule", "paths": [{"fixPath": {"value": "secret-path"}}]}],
        "evidence": [{"path": "spec", "value": "secret-evidence"}],
        "severity": "High",
    }
    return record | changes


def report(*controls, **changes):
    data = {
        "clusterName": "demo-cluster",
        "reportGUID": "made-up",
        "summaryDetails": {"controls": {"C-0016": {"name": "Summary name", "scoreFactor": 9}}},
        "results": [{"resourceID": RESOURCE_ID, "controls": list(controls)}],
        "resources": [
            {
                "resourceID": RESOURCE_ID,
                "object": {
                    "kind": "Deployment",
                    "metadata": {"name": "web", "namespace": "shop"},
                    "data": "secret-object",
                },
            }
        ],
    }
    return data | changes


def test_one_finding_per_control_per_resource():
    name, findings, warnings = parse(report(control(), control("C-0017", "passed")))
    assert name == "kubescape"
    assert [(f.check_id, f.status.value) for f in findings] == [
        ("C-0016", "fail"),
        ("C-0017", "pass"),
    ]
    assert findings[0].account == "demo-cluster"
    assert findings[0].resource_id == "shop/Deployment/web"
    assert findings[0].platform.value == "kubernetes"
    assert findings[0].severity.value == "high"
    assert "C-0016" in findings[0].remediation
    assert warnings == []


@pytest.mark.parametrize("status", ["skipped", "irrelevant", "error", ""])
def test_unchecked_results_are_manual(status):
    _, findings, _ = parse(report(control(status=status)))
    assert findings[0].status.value == "manual"


@pytest.mark.parametrize(
    ("status", "sub_status", "expected"),
    [
        ("passed", "w/exceptions", "manual"),
        ("passed", "irrelevant", "manual"),
        ("passed", "", "pass"),
        ("failed", "w/exceptions", "fail"),
    ],
)
def test_a_pass_with_a_reason_is_not_a_real_pass(status, sub_status, expected):
    record = control() | {"status": {"status": status, "subStatus": sub_status}}
    _, findings, _ = parse(report(record))
    assert findings[0].status.value == expected


def test_values_from_the_cluster_are_never_copied():
    _, findings, _ = parse(report(control()))
    assert "secret" not in findings[0].model_dump_json()


@pytest.mark.parametrize(
    ("score", "severity"), [(9, "critical"), (7, "high"), (4, "medium"), (1, "low")]
)
@pytest.mark.parametrize("word", [None, "Unknown"])
def test_severity_comes_from_the_score_factor_when_not_given(word, score, severity):
    summary = {"controls": {"C-0016": {"scoreFactor": score}}}
    _, findings, _ = parse(report(control(severity=word), summaryDetails=summary))
    assert findings[0].severity.value == severity


def test_no_severity_at_all_counts_as_medium_with_a_warning():
    _, findings, warnings = parse(report(control(severity=None), summaryDetails={}))
    assert findings[0].severity.value == "medium"
    assert any("severity" in warning for warning in warnings)


@pytest.mark.parametrize(
    ("resource_id", "expected"),
    [
        (RESOURCE_ID, "shop/Deployment/web"),
        ("/v1//Namespace/shop", "Namespace/shop"),
        ("something-else", "something-else"),
    ],
)
def test_resource_is_named_from_its_id_without_the_raw_object(resource_id, expected):
    data = report(results=[{"resourceID": resource_id, "controls": [control()]}], resources=None)
    _, findings, _ = parse(data)
    assert findings[0].resource_id == expected


def test_object_without_metadata_is_named_from_its_own_fields():
    resources = [{"resourceID": RESOURCE_ID, "object": {"kind": "User", "name": "sam"}}]
    _, findings, _ = parse(report(control(), resources=resources))
    assert findings[0].resource_id == "User/sam"


def test_missing_name_falls_back_to_the_summary():
    record = control()
    del record["name"]
    _, findings, _ = parse(report(record))
    assert findings[0].title == "Summary name"


def test_report_without_results_warns():
    data = report()
    del data["results"]
    _, findings, warnings = parse(data)
    assert findings == []
    assert any("no results" in warning for warning in warnings)


def test_bad_records_are_skipped_without_losing_the_rest():
    no_status = control("C-0018")
    del no_status["status"]
    data = report(control(), no_status, "text", control("C-0019"))
    data["results"].append({"controls": [control()]})
    data["resources"].append("text")
    count, reasons = skipped(data)
    assert count == 2
    assert len(reasons) == 3


@pytest.mark.parametrize(
    "data",
    [
        {"ClusterName": "demo", "Resources": []},
        {"SchemaVersion": 2, "ArtifactName": "app"},
        {"summaryDetails": {}},
        {"Controls": [{"node_type": "node", "tests": []}]},
        {"checkov_version": "3"},
        [{"summaryDetails": {}, "results": []}],
    ],
)
def test_other_files_are_not_claimed(data):
    adapter = detect_adapter(data)
    assert adapter is None or adapter.name != "kubescape"
