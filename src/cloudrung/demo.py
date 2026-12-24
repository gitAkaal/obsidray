"""Synthetic scanner files for `cloudrung demo`, in the scanners' own formats."""

import csv
import json
from pathlib import Path
from typing import Any, Literal

from cloudrung.answers import render_answers
from cloudrung.models import Answer, Severity, Strict
from cloudrung.pipeline import BuildOptions
from cloudrung.resources import parse_yaml, read_bundled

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


class Catalog(Strict):
    prowler: tuple[ProwlerScan, ...]
    maester: tuple[MaesterTest, ...]
    scubagoggles: tuple[ScubaControl, ...]
    scoutsuite: tuple[ScoutRule, ...]
    trivy_iac: tuple[IacRule, ...]
    trivy_image: tuple[ImagePackage, ...]
    generic: dict[str, tuple[dict[str, str], ...]]
    answers: dict[str, Answer]


def write_demo(out: Path) -> BuildOptions:
    """Write the demo's scanner files and answers under `out`; return how to build them."""
    catalog = parse_yaml(read_bundled(CATALOG), Catalog, CATALOG)
    folder = out / "inputs"
    folder.mkdir(parents=True, exist_ok=True)
    documents = {f"prowler-{scan.provider}": _prowler(scan) for scan in catalog.prowler} | {
        "maester": _maester(catalog.maester),
        "scubagoggles": _scubagoggles(catalog.scubagoggles),
        "trivy-iac": _trivy_iac(catalog.trivy_iac),
        "trivy-image": _trivy_image(catalog.trivy_image),
    }
    inputs = [_write(folder / f"{name}.json", _json(data)) for name, data in documents.items()]
    scout = f"scoutsuite_results =\n{_json(_scoutsuite(catalog.scoutsuite))}"
    inputs.append(_write(folder / "scoutsuite.js", scout))
    inputs += [
        _write_csv(folder / f"generic-{name}.csv", rows) for name, rows in catalog.generic.items()
    ]
    answers = _write(out / "demo-answers.yaml", render_answers(catalog.answers))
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
