"""Synthetic scanner files for `obsidray demo`, in the scanners' own formats."""

import csv
import json
from pathlib import Path
from typing import Any, Literal

from obsidray.answers import render_answers
from obsidray.input_checks import ANSWERS_FILE, INPUTS_FOLDER
from obsidray.models import Answer, Severity, Strict
from obsidray.pipeline import BuildOptions
from obsidray.resources import parse_yaml, read_bundled

ORG = "Demo Org (synthetic data)"
CATALOG = "data/demo_catalog.yaml"


class ProwlerCheck(Strict):
    id: str
    service: str
    severity: Severity
    title: str
    fix: str
    passed: int = 0
    failed: int = 0
    public: bool = False
    tags: dict[str, tuple[str, ...]]


class ProwlerScan(Strict):
    provider: str
    account: str
    name: str
    region: str
    checks: tuple[ProwlerCheck, ...]


class MaesterTest(Strict):
    id: str
    title: str
    severity: str
    result: str
    block: str
    skip: str = ""


class ScubaControl(Strict):
    id: str
    product: str
    group: str
    title: str
    result: str
    criticality: str
    details: str = ""


class ScoutRule(Strict):
    id: str
    service: str
    title: str
    level: str
    checked: int
    items: tuple[str, ...]


class IacRule(Strict):
    id: str
    target: str
    title: str
    severity: str
    status: str
    fix: str


class ImagePackage(Strict):
    id: str
    package: str
    severity: str
    installed: str
    fixed: str
    title: str


class CheckovCheck(Strict):
    id: str
    kind: str
    file: str
    lines: tuple[int, int]
    resource: str
    title: str
    status: Literal["passed", "failed", "skipped"]
    severity: str | None = None


class HubControl(Strict):
    id: str
    resource: str
    title: str
    severity: str
    fix: str
    passed: int
    failed: int
    tags: tuple[str, ...] = ()


class DefenderAssessment(Strict):
    id: str
    resource: str
    title: str
    severity: str
    fix: str
    passed: int = 0
    failed: int = 0


class KubescapeControl(Strict):
    id: str
    title: str
    severity: str
    passed: int = 0
    failed: int = 0
    excepted: int = 0


class BenchCheck(Strict):
    id: str
    node: Literal["master", "node"]
    title: str
    status: Literal["PASS", "FAIL", "WARN"]
    fix: str


class Catalog(Strict):
    prowler: tuple[ProwlerScan, ...]
    maester: tuple[MaesterTest, ...]
    scubagoggles: tuple[ScubaControl, ...]
    scoutsuite: tuple[ScoutRule, ...]
    trivy_iac: tuple[IacRule, ...]
    trivy_image: tuple[ImagePackage, ...]
    checkov: tuple[CheckovCheck, ...]
    securityhub: tuple[HubControl, ...]
    defender: tuple[DefenderAssessment, ...]
    kubescape: tuple[KubescapeControl, ...]
    kube_bench: tuple[BenchCheck, ...]
    generic: dict[str, tuple[dict[str, str], ...]]
    answers: dict[str, Answer]


def write_demo(out: Path) -> BuildOptions:
    """Write the demo's scanner files and answers under `out`; return how to build them."""
    catalog = parse_yaml(read_bundled(CATALOG), Catalog, CATALOG)
    folder = out / INPUTS_FOLDER
    folder.mkdir(parents=True, exist_ok=True)
    documents = {f"prowler-{scan.provider}": _prowler(scan) for scan in catalog.prowler} | {
        "maester": _maester(catalog.maester),
        "scubagoggles": _scubagoggles(catalog.scubagoggles),
        "trivy-iac": _trivy_iac(catalog.trivy_iac),
        "trivy-image": _trivy_image(catalog.trivy_image),
        "checkov": _checkov(catalog.checkov),
        "securityhub": _securityhub(catalog.securityhub),
        "defender": _defender(catalog.defender),
        "kubescape": _kubescape(catalog.kubescape),
        "kube-bench": _kube_bench(catalog.kube_bench),
    }
    inputs = [_write(folder / f"{name}.json", _json(data)) for name, data in documents.items()]
    scout = f"scoutsuite_results =\n{_json(_scoutsuite(catalog.scoutsuite))}"
    inputs.append(_write(folder / "scoutsuite.js", scout))
    inputs += [
        _write_csv(folder / f"generic-{name}.csv", rows) for name, rows in catalog.generic.items()
    ]
    answers = _write(out / ANSWERS_FILE, render_answers(catalog.answers))
    return BuildOptions(inputs=tuple(inputs), answers=answers, org=ORG, synthetic=True)


def _json(data: Any) -> str:
    return json.dumps(data, indent=1)


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def _write_csv(path: Path, rows: tuple[dict[str, str], ...]) -> Path:
    columns = list(dict.fromkeys(column for row in rows for column in row))
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, columns, restval="")
        writer.writeheader()
        writer.writerows(rows)
    return path


def _prowler(scan: ProwlerScan) -> list[dict[str, Any]]:
    return [
        _prowler_result(scan, check, status, number)
        for check in scan.checks
        for status, count in (("FAIL", check.failed), ("PASS", check.passed))
        for number in range(1, count + 1)
    ]


def _prowler_result(
    scan: ProwlerScan, check: ProwlerCheck, status: Literal["PASS", "FAIL"], number: int
) -> dict[str, Any]:
    resource = f"{check.service}-{status.lower()}-{number:03d}"
    uid = f"{scan.provider}:{scan.account}:{scan.region}:{check.id}/{resource}"
    return {
        "metadata": {"event_code": check.id, "product": {"name": "Prowler"}},
        "finding_info": {"uid": uid, "title": check.title, "desc": check.title},
        "status_code": status,
        "status": "New",
        "status_detail": f"{resource}: {status}",
        "severity": check.severity.capitalize(),
        "remediation": {"desc": check.fix},
        "resources": [
            {
                "uid": uid,
                "name": resource,
                "region": scan.region,
                "labels": [],
                "group": {"name": check.service},
            }
        ],
        "cloud": {
            "provider": scan.provider,
            "region": scan.region,
            "account": {"uid": scan.account, "name": scan.name},
        },
        "unmapped": {
            "compliance": check.tags,
            "categories": ["internet-exposed"] if check.public else [],
        },
    }


def _maester(tests: tuple[MaesterTest, ...]) -> dict[str, Any]:
    return {
        "TenantId": "00000000-0000-4000-8000-000000000002",
        "TenantName": "Demo tenant",
        "Tests": [
            {
                "Id": test.id,
                "Title": test.title,
                "Severity": test.severity,
                "Result": test.result,
                "Block": test.block,
                "HelpUrl": "",
                "ResultDetail": {"TestTitle": test.title, "TestSkipped": test.skip},
            }
            for test in tests
        ],
    }


def _scubagoggles(controls: tuple[ScubaControl, ...]) -> dict[str, Any]:
    products: dict[str, list[dict[str, Any]]] = {}
    for control in controls:
        row = {
            "Control ID": control.id,
            "Requirement": control.title,
            "Result": control.result,
            "Criticality": control.criticality,
            "Details": control.details,
        }
        products.setdefault(control.product, []).append(
            {"GroupName": control.group, "Controls": [row]}
        )
    return {"MetaData": {"DisplayName": "Demo workspace"}, "Results": products}


def _scoutsuite(rules: tuple[ScoutRule, ...]) -> dict[str, Any]:
    services: dict[str, dict[str, Any]] = {}
    for rule in rules:
        service = services.setdefault(rule.service, {"findings": {}})
        service["findings"][rule.id] = {
            "description": rule.title,
            "level": rule.level,
            "items": rule.items,
            "checked_items": rule.checked,
            "flagged_items": len(rule.items),
            "rationale": rule.title,
            "remediation": "",
        }
    return {"provider_code": "aws", "account_id": "444455556666", "services": services}


def _trivy_iac(rules: tuple[IacRule, ...]) -> dict[str, Any]:
    targets: dict[str, list[dict[str, str]]] = {}
    for rule in rules:
        targets.setdefault(rule.target, []).append(
            {
                "ID": rule.id,
                "Title": rule.title,
                "Status": rule.status,
                "Severity": rule.severity,
                "Message": rule.title,
                "Resolution": rule.fix,
            }
        )
    results = [
        {"Target": target, "Class": "config", "Type": "terraform", "Misconfigurations": found}
        for target, found in targets.items()
    ]
    return _trivy("demo-infrastructure", "repository", results)


def _trivy_image(packages: tuple[ImagePackage, ...]) -> dict[str, Any]:
    image = "registry.example/demo-web:1.0"
    found = [
        {
            "VulnerabilityID": package.id,
            "PkgName": package.package,
            "InstalledVersion": package.installed,
            "FixedVersion": package.fixed,
            "Severity": package.severity,
            "Title": package.title,
        }
        for package in packages
    ]
    result = {"Target": image, "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": found}
    return _trivy(image, "container_image", [result])


def _trivy(name: str, kind: str, results: list[dict[str, Any]]) -> dict[str, Any]:
    return {"SchemaVersion": 2, "ArtifactName": name, "ArtifactType": kind, "Results": results}


def _checkov(checks: tuple[CheckovCheck, ...]) -> list[dict[str, Any]]:
    """One report per file type, as Checkov writes when it finds more than one."""
    kinds: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for check in checks:
        empty = {"passed_checks": [], "failed_checks": [], "skipped_checks": []}
        kinds.setdefault(check.kind, empty)[f"{check.status}_checks"].append(
            {
                "check_id": check.id,
                "check_name": check.title,
                "check_result": {"result": check.status.upper()},
                "file_path": check.file,
                "file_line_range": check.lines,
                "resource": check.resource,
                "severity": check.severity,
                "guideline": f"https://docs.example/checkov/{check.id}",
            }
        )
    return [
        {
            "check_type": kind,
            "results": results | {"parsing_errors": []},
            "summary": {name.removesuffix("_checks"): len(found) for name, found in results.items()}
            | {"checkov_version": "3.0.0"},
        }
        for kind, results in kinds.items()
    ]


def _securityhub(controls: tuple[HubControl, ...]) -> dict[str, Any]:
    return {
        "Findings": [
            _hub_finding(control, status, number)
            for control in controls
            for status, count in (("FAILED", control.failed), ("PASSED", control.passed))
            for number in range(1, count + 1)
        ]
    }


def _hub_finding(
    control: HubControl, status: Literal["PASSED", "FAILED"], number: int
) -> dict[str, Any]:
    region, account = "ap-south-1", "111122223333"
    service = control.id.partition(".")[0].lower()
    resource = f"arn:aws:{service}:{region}:{account}:demo-{status.lower()}-{number:03d}"
    return {
        "SchemaVersion": "2018-10-08",
        "Id": f"{resource}/{control.id}",
        "ProductArn": f"arn:aws:securityhub:{region}::product/aws/securityhub",
        "ProductName": "Security Hub",
        "GeneratorId": f"security-control/{control.id}",
        "AwsAccountId": account,
        "Region": region,
        "Types": ["Software and Configuration Checks/Industry and Regulatory Standards"],
        "Severity": {"Label": control.severity if status == "FAILED" else "INFORMATIONAL"},
        "Title": control.title,
        "Description": control.title,
        "Remediation": {"Recommendation": {"Text": control.fix}},
        "Resources": [{"Type": control.resource, "Id": resource, "Region": region}],
        "Compliance": {
            "Status": status,
            "SecurityControlId": control.id,
            "RelatedRequirements": control.tags,
        },
        "Workflow": {"Status": "NEW" if status == "FAILED" else "RESOLVED"},
        "RecordState": "ACTIVE",
    }


def _defender(assessments: tuple[DefenderAssessment, ...]) -> dict[str, Any]:
    return {
        "value": [
            _defender_result(assessment, code, number)
            for assessment in assessments
            for code, count in (("Unhealthy", assessment.failed), ("Healthy", assessment.passed))
            for number in range(1, count + 1)
        ]
    }


def _defender_result(
    assessment: DefenderAssessment, code: Literal["Healthy", "Unhealthy"], number: int
) -> dict[str, Any]:
    group = "/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/demo"
    resource = f"{group}/providers/{assessment.resource}/demo-{code.lower()}-{number:03d}"
    return {
        "id": f"{resource}/providers/Microsoft.Security/assessments/{assessment.id}",
        "name": assessment.id,
        "type": "Microsoft.Security/assessments",
        "properties": {
            "displayName": assessment.title,
            "status": {"code": code},
            "metadata": {
                "severity": assessment.severity,
                "description": assessment.title,
                "remediationDescription": assessment.fix,
            },
            "resourceDetails": {"Source": "Azure", "Id": resource},
        },
    }


def _kubescape(controls: tuple[KubescapeControl, ...]) -> dict[str, Any]:
    return {
        "clusterName": "demo-cluster",
        "reportGUID": "00000000-0000-4000-8000-000000000003",
        "summaryDetails": {
            "controls": {control.id: {"name": control.title} for control in controls}
        },
        "results": [
            _kubescape_result(control, status, sub_status, number)
            for control in controls
            for status, sub_status, count in (
                ("failed", "", control.failed),
                ("passed", "w/exceptions", control.excepted),
                ("passed", "", control.passed),
            )
            for number in range(1, count + 1)
        ],
        "resources": [],
    }


def _kubescape_result(
    control: KubescapeControl, status: str, sub_status: str, number: int
) -> dict[str, Any]:
    group = "excepted" if sub_status else status
    return {
        "resourceID": f"apps/v1/payments/Deployment/demo-{group}-{number:03d}",
        "controls": [
            {
                "controlID": control.id,
                "name": control.title,
                "severity": control.severity,
                "status": {"status": status, "subStatus": sub_status},
            }
        ],
    }


def _kube_bench(checks: tuple[BenchCheck, ...]) -> dict[str, Any]:
    return {
        "Controls": [
            {
                "node_type": check.node,
                "tests": [
                    {
                        "desc": check.title,
                        "results": [
                            {
                                "test_number": check.id,
                                "test_desc": check.title,
                                "status": check.status,
                                "remediation": check.fix,
                            }
                        ],
                    }
                ],
            }
            for check in checks
        ]
    }
