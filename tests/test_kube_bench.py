"""The kube-bench reader, on small made-up reports."""

import pytest
from test_adapters import parse, skipped

from obsidray.adapters import detect_adapter


def check(number, status, **changes):
    record = {
        "test_number": number,
        "test_desc": f"Ensure that setting {number} of the kubelet is safe",
        "audit": "cat /etc/secret-command",
        "AuditConfig": "cat /etc/secret-config",
        "AuditEnv": "secret-env",
        "type": "",
        "remediation": "Edit the kubelet config file.",
        "status": status,
        "actual_value": "secret-value",
        "expected_result": "secret-expected",
        "reason": "secret-reason",
        "scored": True,
    }
    return record | changes


def controls(node="node", results=None):
    return {
        "id": "4",
        "node_type": node,
        "tests": [{"section": "4.1", "desc": "Worker files", "results": results or []}],
    }


REPORT = controls(results=[check("4.1.1", "PASS"), check("4.1.2", "FAIL")])
LAYOUTS = {
    "with totals": {"Controls": [REPORT], "Totals": {"total_pass": 1}},
    "no totals": [REPORT],
    "single node type": REPORT,
}


@pytest.mark.parametrize("data", LAYOUTS.values(), ids=LAYOUTS)
def test_every_layout_is_read(data):
    name, findings, warnings = parse(data)
    assert name == "kube-bench"
    assert [(f.check_id, f.status.value) for f in findings] == [
        ("kube-bench-4.1.1", "pass"),
        ("kube-bench-4.1.2", "fail"),
    ]
    assert findings[0].resource_id == "node"
    assert findings[0].platform.value == "kubernetes"
    assert findings[0].area.value == "containers"
    assert findings[0].severity.value == "medium"
    assert findings[0].description == "Worker files, on node nodes."
    assert findings[0].remediation == "Edit the kubelet config file."
    assert any("severity" in warning for warning in warnings)


@pytest.mark.parametrize("status", ["WARN", "INFO", "OTHER"])
def test_unchecked_results_are_manual(status):
    _, findings, _ = parse([controls(results=[check("1", status, type="manual")])])
    assert findings[0].status.value == "manual"


def test_commands_and_values_are_never_copied():
    _, findings, _ = parse([REPORT])
    assert not any("secret" in finding.model_dump_json() for finding in findings)


def test_each_node_type_is_its_own_resource():
    results = [check("1.1.1", "PASS")]
    _, findings, _ = parse([controls("master", results), controls("etcd", results)])
    assert [f.resource_id for f in findings] == ["master", "etcd"]
    assert findings[0].id != findings[1].id


def test_optional_fields_may_be_missing():
    bare = {"test_number": "1", "test_desc": "A check", "status": "PASS"}
    report = {"node_type": "master", "tests": [{"results": [bare]}, {"results": None}]}
    _, findings, _ = parse([report])
    assert findings[0].description == "Benchmark check, on master nodes."
    assert findings[0].remediation == ""


def test_bad_records_are_skipped_without_losing_the_rest():
    no_status = {"test_number": "2", "test_desc": "No status"}
    broken = controls(results=[check("1", "PASS"), no_status, "text", check("3", "PASS")])
    count, reasons = skipped([broken, {"node_type": "node"}, {"tests": None, "node_type": "x"}])
    assert count == 2
    assert len(reasons) == 4


@pytest.mark.parametrize(
    "data",
    [
        {"Controls": []},
        {"Controls": "text"},
        [{"node_type": "node"}],
        {"ClusterName": "demo", "Resources": []},
        {"SchemaVersion": 2, "ArtifactName": "app"},
        {"summaryDetails": {}, "results": []},
        {"checkov_version": "3"},
    ],
)
def test_other_files_are_not_claimed(data):
    adapter = detect_adapter(data)
    assert adapter is None or adapter.name != "kube-bench"
