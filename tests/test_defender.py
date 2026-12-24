import pytest

from obsidray.adapters import ADAPTERS, detect_adapter
from obsidray.adapters.base import Intake
from obsidray.classify import Classifier
from obsidray.models import Platform, Severity, Status
from obsidray.resources import Overrides, load_mapping

SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
STORAGE = (
    f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg/providers"
    "/Microsoft.Storage/storageAccounts/demo"
)


def assessment(code="Unhealthy", severity="High", **properties):
    name = f"check-{code}"
    return {
        "id": f"{STORAGE}/providers/Microsoft.Security/assessments/{name}",
        "name": name,
        "type": "Microsoft.Security/assessments",
        "properties": {
            "displayName": "Storage accounts should restrict network access",
            "resourceDetails": {"source": "Azure", "id": STORAGE},
            "status": {"code": code},
            "metadata": {"severity": severity, "remediationDescription": "Add a firewall rule."},
            "additionalData": {"token": "do-not-copy"},
            **properties,
        },
    }


def parse(data):
    intake = Intake(Classifier(load_mapping(), Overrides()))
    adapter = detect_adapter(data)
    assert adapter is not None
    assert adapter.name == "defender"
    return list(adapter.parse(data, intake)), intake


def flattened(record):
    """The shape `az security assessment list` prints: no "properties" wrapper."""
    return {**{k: v for k, v in record.items() if k != "properties"}, **record["properties"]}


@pytest.mark.parametrize(
    "data",
    [
        {"value": [assessment()]},
        [flattened(assessment())],
        {"data": [assessment()], "count": 1},
        [assessment()],
    ],
    ids=["rest", "cli", "graph", "graph-rows"],
)
def test_reads_each_json_form(data):
    findings, intake = parse(data)
    (finding,) = findings
    assert finding.platform is Platform.AZURE
    assert finding.status is Status.FAIL
    assert finding.severity is Severity.HIGH
    assert finding.check_id == "check-Unhealthy"
    assert finding.resource_id == STORAGE
    assert finding.account == SUBSCRIPTION
    assert finding.remediation == "Add a firewall rule."
    assert "do-not-copy" not in finding.model_dump_json()
    assert intake.warnings == []


def test_maps_pass_and_not_applicable():
    exempt = assessment("NotApplicable")
    exempt["properties"]["status"] |= {"cause": "Exempt", "description": "Waived."}
    findings, _ = parse([assessment("Healthy"), exempt])
    assert [f.status for f in findings] == [Status.PASS, Status.MANUAL]
    assert findings[1].description == "Not applicable in Defender (cause: Exempt). Waived."


def test_missing_optional_fields():
    record = assessment()
    record["properties"] = {
        "displayName": "Bare assessment",
        "status": {"code": "NotApplicable"},
        "resourceDetails": {"Source": "Azure", "Id": STORAGE},
    }
    del record["id"]
    findings, intake = parse([record, record])
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].account == SUBSCRIPTION
    assert findings[0].remediation == ""
    assert findings[0].description.startswith("Not applicable in Defender (cause: not given).")
    assert intake.warnings == [
        "Defender gave no severity for some assessments, so they count as medium."
    ]


def test_skips_malformed_records():
    no_status = assessment()
    del no_status["properties"]["status"]
    findings, intake = parse(
        [assessment(), no_status, assessment("Odd"), assessment(displayName=None), "text"]
    )
    assert len(findings) == 1
    assert len(intake.skipped) == 4


@pytest.mark.parametrize(
    "data",
    [
        [],
        {"value": []},
        {"value": [{"type": "Microsoft.Security/alerts"}]},
        {"Findings": [{"SchemaVersion": "2018-10-08"}]},
        [{"status_code": "FAIL", "finding_info": {}}],
        {"SchemaVersion": 2, "Results": []},
        {"check_type": "terraform", "results": {}},
        [{"check_id": "x", "status": "FAIL"}],
    ],
)
def test_leaves_other_files_alone(data):
    assert not ADAPTERS["defender"].detect(data)
