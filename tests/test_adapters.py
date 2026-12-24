"""Each scanner adapter, run on a small sample of that scanner's output."""

import pytest

from obsidray.adapters import ADAPTERS, detect_adapter
from obsidray.adapters.base import Intake
from obsidray.classify import Classifier
from obsidray.resources import Overrides, load_mapping


def parse(data):
    """Findings and warnings from the adapter that recognises `data`."""
    intake = Intake(Classifier(load_mapping(), Overrides()))
    adapter = detect_adapter(data)
    assert adapter is not None
    return adapter.name, list(adapter.parse(data, intake)), intake.warnings


def skipped(data):
    """How many findings the adapter still reads, and why it skipped the other records."""
    intake = Intake(Classifier(load_mapping(), Overrides()))
    return len(list(detect_adapter(data).parse(data, intake))), intake.skipped


def ocsf(**changes):
    record = {
        "metadata": {"event_code": "s3_bucket_public_access", "product": {"name": "Prowler"}},
        "finding_info": {"title": "S3 bucket blocks public access", "desc": "Checks the bucket."},
        "status_code": "FAIL",
        "status": "New",
        "severity": "Critical",
        "status_detail": "Bucket logs is public.",
        "remediation": {"desc": "Turn on Block Public Access."},
        "resources": [
            {"uid": "arn:aws:s3:::logs", "region": "ap-south-1", "group": {"name": "s3"}}
        ],
        "cloud": {"provider": "aws", "account": {"uid": "111122223333", "name": "shop-prod"}},
        "unmapped": {"compliance": {"CIS-3.0": ["2.1.4"]}, "categories": ["internet-exposed"]},
    }
    return record | changes


def test_prowler_ocsf():
    name, [finding], warnings = parse([ocsf()])
    assert (name, warnings) == ("prowler", [])
    assert (finding.platform, finding.status, finding.severity) == ("aws", "fail", "critical")
    assert (finding.account, finding.region) == ("111122223333", "ap-south-1")
    assert finding.resource_id == "arn:aws:s3:::logs"
    assert finding.description == "Bucket logs is public."
    assert (finding.exposure, finding.environment) == ("internet", "prod")
    assert finding.control_tags == ("CIS-3.0:2.1.4",)


def test_prowler_ocsf_with_only_the_fields_it_must_have():
    record = ocsf(severity=None, remediation=None, resources=None, unmapped=None)
    _, [finding], _ = parse([record])
    assert (finding.severity, finding.resource_id, finding.control_tags) == ("medium", "", ())


def test_prowler_muted_finding_is_not_counted_as_a_failure():
    _, [finding], _ = parse([ocsf(status="Suppressed")])
    assert finding.status == "manual"
    assert finding.description.startswith("Muted in Prowler.")


def test_prowler_unknown_provider_is_reported_once():
    record = ocsf(cloud={"provider": "nimbus"})
    _, findings, warnings = parse([record, record])
    assert findings == []
    assert warnings == ["Prowler provider 'nimbus' is not supported; checks skipped"]


def test_prowler_kubernetes_record_has_no_cloud_block():
    _, [finding], warnings = parse([ocsf(cloud=None, unmapped=None)])
    assert (finding.platform, warnings) == ("kubernetes", [])


def test_prowler_native():
    name, [finding], _ = parse(
        [
            {
                "Provider": "aws",
                "CheckID": "iam_root_mfa_enabled",
                "CheckTitle": "Root account has MFA",
                "Status": "PASS",
                "StatusExtended": "MFA is on.",
                "Severity": "critical",
                "AccountId": "111122223333",
                "Region": "us-east-1",
                "ResourceArn": "arn:aws:iam::111122223333:root",
                "ServiceName": "iam",
                "Remediation": {"Recommendation": {"Text": "Turn on MFA."}},
                "Compliance": {"CIS-1.5": ["1.5", "1.6"]},
            }
        ]
    )
    assert name == "prowler"
    assert (finding.area, finding.status) == ("identity", "pass")
    assert finding.remediation == "Turn on MFA."
    assert finding.control_tags == ("CIS-1.5:1.5", "CIS-1.5:1.6")


VULNERABILITIES = [
    {"PkgName": "openssl", "VulnerabilityID": "CVE-1", "Severity": "HIGH", "FixedVersion": "3.1"},
    {"PkgName": "openssl", "VulnerabilityID": "CVE-2", "Severity": "UNKNOWN"},
]


def trivy(kind, *results):
    return {"SchemaVersion": 2, "ArtifactName": "shop", "ArtifactType": kind, "Results": results}


def test_trivy_image():
    results = {"Target": "debian", "Class": "os-pkgs", "Vulnerabilities": VULNERABILITIES}
    name, findings, _ = parse(trivy("container_image", results))
    assert name == "trivy"
    assert {(f.platform, f.area, f.check_id) for f in findings} == {
        ("kubernetes", "containers", "trivy-vuln-openssl")
    }
    assert len({f.id for f in findings}) == 2
    assert [f.severity for f in findings] == ["high", "info"]
    assert findings[0].remediation == "Upgrade openssl to 3.1 or later, then redeploy what uses it."
    assert "No fixed version" in findings[1].remediation


def test_trivy_image_without_vulnerabilities_passes():
    _, [finding], _ = parse(trivy("container_image", {"Target": "debian", "Class": "os-pkgs"}))
    assert (finding.check_id, finding.status) == ("trivy-vuln-none", "pass")


def test_trivy_repository():
    checks = [
        {"ID": "AVD-1", "Title": "Bucket is encrypted", "Status": "PASS", "Severity": "LOW"},
        {"ID": "AVD-2", "Title": "Bucket is private", "Status": "FAIL", "Severity": "HIGH"},
    ]
    root_user = {"ID": "DS002", "Title": "Image user is root", "Status": "FAIL"}
    _, findings, _ = parse(
        trivy(
            "repository",
            {"Target": "main.tf", "Type": "terraform", "Misconfigurations": checks},
            {"Target": "Dockerfile", "Type": "dockerfile", "Misconfigurations": [root_user]},
        )
    )
    assert [(f.status, f.area, f.resource_id) for f in findings] == [
        ("pass", "devsecops_iac", "main.tf"),
        ("fail", "devsecops_iac", "main.tf"),
        ("fail", "containers", "Dockerfile"),
    ]
    assert {f.platform for f in findings} == {"iac"}


def test_trivy_never_copies_a_secret():
    secret = {
        "RuleID": "aws-access-key-id",
        "Title": "AWS Access Key ID",
        "Severity": "CRITICAL",
        "StartLine": 7,
        "Match": "key = EXAMPLE-SECRET",
    }
    _, [finding], _ = parse(trivy("filesystem", {"Target": ".env", "Secrets": [secret]}))
    assert finding.check_id == "trivy-secret-aws-access-key-id"
    assert "line 7" in finding.description
    assert "EXAMPLE-SECRET" not in finding.model_dump_json()


def test_trivy_cluster():
    check = {"ID": "KSV017", "Title": "Privileged container", "Status": "FAIL", "Severity": "HIGH"}
    deployment = {"Namespace": "prod", "Kind": "Deployment", "Name": "web"}
    report = {
        "ClusterName": "main",
        "Resources": [
            deployment | {"Results": [{"Target": "web", "Misconfigurations": [check]}]},
            {"Kind": "Node", "Name": "n1", "Error": "timed out"},
        ],
    }
    _, [finding], warnings = parse(report)
    assert (finding.platform, finding.account) == ("kubernetes", "main")
    assert (finding.resource_id, finding.environment) == ("prod/Deployment/web", "prod")
    assert warnings == ["Trivy could not scan Node/n1: timed out"]


def test_trivy_cluster_with_separate_lists():
    workload = {"Namespace": "shop", "Kind": "Deployment", "Name": "web"}
    check = {"ID": "KSV001", "Title": "Can elevate its privileges", "Status": "FAIL"}
    report = {
        "ClusterName": "",
        "Vulnerabilities": [workload | {"Results": [{"Vulnerabilities": VULNERABILITIES}]}],
        "Misconfigurations": [workload | {"Results": [{"Misconfigurations": [check]}]}],
    }
    _, findings, _ = parse(report)
    assert [f.check_id for f in findings] == ["trivy-vuln-openssl"] * 2 + ["KSV001"]
    assert {f.resource_id for f in findings} == {"shop/Deployment/web"}


def maester_test(result, **detail):
    return {
        "Id": f"MT.{result}.{len(detail)}.{detail.get('TestSkipped', '')}",
        "Name": "Admins use MFA",
        "Title": "Admins use MFA",
        "Severity": "High",
        "Result": result,
        "HelpUrl": "https://maester.dev/docs/tests/x",
        "ResultDetail": detail or None,
    }


def test_maester():
    tests = [
        maester_test("Passed"),
        maester_test("Failed"),
        maester_test("Skipped", TestSkipped="NotLicensedEntraIDP2", SkippedReason="Needs P2"),
        maester_test("Skipped", SkippedReason="This tenant is not licensed for Entra ID P2"),
        maester_test("Skipped", TestSkipped="NotConnectedExchange", SkippedReason="Not connected"),
    ]
    name, findings, _ = parse({"TenantId": "t-1", "TenantName": "Contoso", "Tests": tests})
    assert name == "maester"
    assert [f.status for f in findings] == [
        "pass",
        "fail",
        "not_applicable_license",
        "not_applicable_license",
        "manual",
    ]
    assert {(f.platform, f.account) for f in findings} == {("m365", "Contoso")}
    assert findings[1].remediation == "Follow the guidance at https://maester.dev/docs/tests/x"


def scuba_control(control_id, result, criticality="Shall", details=""):
    return {
        "Control ID": control_id,
        "Requirement": "Legacy login <b>SHALL</b> be blocked",
        "Result": result,
        "Criticality": criticality,
        "Details": details,
    }


def test_scuba():
    controls = [
        scuba_control("MS.AAD.1.1v1", "Pass"),
        scuba_control("MS.AAD.1.2v1", "Warning", criticality="Should"),
        scuba_control(
            "MS.AAD.2.1v1",
            "Fail",
            details="Your tenant does not have a Microsoft Entra ID P2 license",
        ),
        scuba_control("GWS.GMAIL.1.1v1", "Fail"),
        scuba_control("MS.AAD.9.9v1", "N/A"),
    ]
    data = {
        "MetaData": {"DisplayName": "Contoso"},
        "Results": {"AAD": [{"GroupName": "Legacy Authentication", "Controls": controls}]},
    }
    name, findings, _ = parse(data)
    assert name == "maester"
    assert [(f.platform, f.status, f.severity) for f in findings] == [
        ("m365", "pass", "high"),
        ("m365", "fail", "medium"),
        ("m365", "not_applicable_license", "high"),
        ("google_workspace", "fail", "high"),
        ("m365", "manual", "high"),
    ]
    assert findings[0].title == "Legacy login SHALL be blocked"


@pytest.mark.parametrize(
    ("requirement", "area"),
    [
        ("A DMARC policy SHALL be published", "network"),
        ("Account self-recovery SHALL be disabled", "identity"),
        ("Device code authentication SHOULD be blocked", "identity"),
        ("Sharing SHALL be limited to existing guests", "data"),
        ("Disaster recovery SHALL be tested", "incident_response"),
        ("Unapproved AI agents SHALL be blocked", "ai_workloads"),
        ("Chat content reporting SHALL be on", "logging"),
        ("Guests SHALL wait in the lobby", "identity"),
        ("Bulk complaint threshold SHOULD be low", "network"),
        ("Customer lockbox SHOULD be on", "data"),
        ("Automatic forwarding SHALL be disabled", "data"),
        ("IP forwarding SHALL be disabled", "devsecops_iac"),
    ],
)
def test_scuba_area_comes_from_the_requirement(requirement, area):
    control = scuba_control("MS.X.1.1v1", "Fail") | {"Requirement": requirement}
    _, [finding], _ = parse({"MetaData": {}, "Results": {"X": [{"Controls": [control]}]}})
    assert finding.area == area


def test_scuba_warning_that_mentions_a_licence_stays_a_failure():
    details = "The Teams location requires DLP for Teams included in E5 licenses."
    controls = [scuba_control("MS.SECURITYSUITE.3.2v1", "Warning", details=details)]
    controls[0]["Requirement"] = (
        "The &quot;Teams&quot; location SHOULD be on. <div class='badges'>Log-Based</div>"
    )
    _, [finding], _ = parse({"MetaData": {}, "Results": {"SS": [{"Controls": controls}]}})
    assert finding.status == "fail"
    assert finding.title == 'The "Teams" location SHOULD be on.'


def scoutsuite(provider="aws"):
    rule = {
        "description": "Security group opens SSH to all",
        "rationale": "Anyone can try to log in.",
        "level": "danger",
        "checked_items": 3,
        "flagged_items": 1,
        "items": ["ec2.regions.ap-south-1.vpcs.v1.security_groups.sg1"],
    }
    services = {"ec2": {"findings": {"ec2-ssh-open": rule}}, "s3": None}
    return {"provider_code": provider, "account_id": "111122223333", "services": services}


def test_scoutsuite():
    name, findings, _ = parse(scoutsuite())
    assert name == "scoutsuite"
    assert [f.status for f in findings] == ["fail", "pass", "pass"]
    assert (findings[0].severity, findings[0].region) == ("high", "ap-south-1")
    assert len({f.id for f in findings}) == 3


def test_scoutsuite_unknown_provider():
    _, findings, warnings = parse(scoutsuite("nimbus"))
    assert findings == []
    assert warnings == ["ScoutSuite provider 'nimbus' is not supported"]


ROW = {"platform": "AWS", "check_id": "kms-rotation", "title": "Rotate KMS keys", "status": "FAIL"}


def test_generic_rows():
    row = ROW | {"severity": "Low", "area": "Data", "effort_hours": "3", "region": ""}
    name, [finding], _ = parse([row | {"control_tags": "a:1; b:2;"}])
    assert name == "generic"
    assert (finding.platform, finding.status, finding.severity) == ("aws", "fail", "low")
    assert (finding.effort_hours, finding.source) == (3, "generic")
    assert finding.control_tags == ("a:1", "b:2")


def test_generic_json():
    _, [finding], _ = parse({"schema": "obsidray/v1", "findings": [ROW | {"source": "nessus"}]})
    assert finding.source == "nessus"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"title": ""}, "finding 2: no title"),
        ({"status": "broken"}, "finding 2: status: "),
        ({"area": "encryption"}, "finding 2: 'encryption' is not a valid Area"),
    ],
)
def test_generic_names_the_bad_row(change, message):
    read, [reason] = skipped([ROW, ROW | change])
    assert read == 1
    assert reason.startswith(message)


def test_a_bad_record_is_skipped_and_the_rest_is_read():
    good, bad = maester_test("Failed"), maester_test("Failed") | {"Title": None, "Name": None}
    scuba = [scuba_control("MS.AAD.1.1v1", "Fail"), {"Control ID": "MS.AAD.1.2v1"}]
    scout = scoutsuite()
    scout["services"]["iam"] = {"findings": {"iam-broken": {"level": "danger"}}}
    check = {"ID": "A1", "Title": "Bucket is private", "Status": "FAIL", "Severity": "HIGH"}
    terraform = {"Target": "main.tf", "Type": "terraform", "Misconfigurations": [check, "broken"]}
    reports = {
        "prowler": [ocsf(), ocsf(finding_info=None)],
        "maester": {"TenantId": "t-1", "Tests": [good, bad]},
        "scuba": {"MetaData": {}, "Results": {"AAD": [{"GroupName": "G", "Controls": scuba}]}},
        "scoutsuite": scout,
        "trivy": trivy("repository", terraform),
    }
    results = {name: skipped(data) for name, data in reports.items()}
    assert {name: (read, len(reasons)) for name, (read, reasons) in results.items()} == {
        "prowler": (1, 1),
        "maester": (1, 1),
        "scuba": (1, 1),
        "scoutsuite": (3, 1),
        "trivy": (1, 1),
    }


def test_a_skip_reason_never_copies_the_record():
    _, [reason] = skipped([ROW, ROW | {"status": "EXAMPLE-SECRET"}])
    assert "EXAMPLE-SECRET" not in reason


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        {},
        "text",
        [1],
        {"name": "package", "version": "1.0"},
        [{"finding_info": {}, "metadata": None}],
        [{"finding_info": {}, "metadata": {"product": "Prowler"}}],
        [{"finding_info": {}, "metadata": {"product": {"name": "Other scanner"}}}],
    ],
)
def test_other_json_is_not_recognised(data):
    assert detect_adapter(data) is None


def test_every_adapter_is_listed_under_its_own_name():
    assert [adapter.name for adapter in ADAPTERS.values()] == list(ADAPTERS)
