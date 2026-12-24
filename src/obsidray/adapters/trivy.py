"""Trivy JSON: IaC misconfigurations, image and dependency vulnerabilities, cluster reports."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from obsidray.adapters.base import Intake, clean, severity_of
from obsidray.models import Area, Finding, Platform, Severity, Status

# The lists of workloads in a cluster report. Trivy has renamed them over time.
CLUSTER_LISTS = ("Resources", "Findings", "Vulnerabilities", "Misconfigurations")
CONTAINER_CONFIG_TYPES = {"dockerfile", "kubernetes", "helm"}
NO_VULNERABILITIES = {
    "check_id": "trivy-vuln-none",
    "title": "No known vulnerable packages found",
    "severity": Severity.HIGH,
    "status": Status.PASS,
}


@dataclass(frozen=True)
class Scope:
    """What the results belong to. `area` is None when the classifier should decide."""

    platform: Platform
    area: Area | None
    account: str
    resource: str = ""
    context: str = ""

    def fields(self, target: str) -> dict[str, Any]:
        return {
            "source": "trivy",
            "platform": self.platform,
            "area": self.area,
            "account": self.account,
            "resource_id": self.resource or target,
        }


class TrivyAdapter:
    name = "trivy"
    label = "Trivy JSON (config, image, filesystem, repository, Kubernetes)"

    def detect(self, data: Any) -> bool:
        if not isinstance(data, dict):
            return False
        is_cluster = "ClusterName" in data and any(key in data for key in CLUSTER_LISTS)
        return is_cluster or ("SchemaVersion" in data and "ArtifactName" in data)

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]:
        if "ClusterName" in data:
            yield from _cluster(data, intake)
            return
        account = clean(data["ArtifactName"])
        if data.get("ArtifactType") == "container_image":
            scope = Scope(Platform.KUBERNETES, Area.CONTAINERS, account, account, account)
        else:
            scope = Scope(Platform.IAC, Area.DEVSECOPS_IAC, account, "", account)
        yield from _results(data, scope, intake)


def _cluster(data: dict[str, Any], intake: Intake) -> Iterator[Finding]:
    def read(item: dict[str, Any]) -> Iterator[Finding]:
        namespace = clean(item.get("Namespace"))
        parts = (namespace, clean(item.get("Kind")), clean(item.get("Name")))
        name = "/".join(part for part in parts if part)
        scope = Scope(Platform.KUBERNETES, None, clean(data["ClusterName"]), name, namespace)
        if item.get("Error"):
            intake.warn(f"Trivy could not scan {name}: {item['Error']}")
        return _results(item, scope, intake)

    workloads = [item for key in CLUSTER_LISTS for item in data.get(key) or []]
    return intake.each(workloads, read)


def _results(report: dict[str, Any], scope: Scope, intake: Intake) -> Iterator[Finding]:
    def read(result: dict[str, Any]) -> Iterator[Finding]:
        target = clean(result.get("Target"))
        base = scope.fields(target)
        context = f"{scope.context} {target}"
        config, vulnerable = dict(base), base | {"area": scope.area or Area.CONTAINERS}
        if scope.area and clean(result.get("Type")) in CONTAINER_CONFIG_TYPES:
            config["area"] = Area.CONTAINERS
        kinds = (
            ("Misconfigurations", config, _misconfiguration),
            ("Vulnerabilities", vulnerable, _vulnerability),
            ("Secrets", base | {"area": Area.DEVSECOPS_IAC}, _secret),
        )
        for key, shared, fields_of in kinds:
            yield from intake.each(
                result.get(key) or [],
                lambda item, shared=shared, fields_of=fields_of: [
                    intake.build(shared | fields_of(item), context=context)
                ],
            )
        if not result.get("Vulnerabilities") and result.get("Class") in ("os-pkgs", "lang-pkgs"):
            yield intake.build(vulnerable | NO_VULNERABILITIES, context=context)

    return intake.each(report.get("Results") or [], read)


def _misconfiguration(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "check_id": item["ID"],
        "title": item["Title"],
        "description": clean(item.get("Message") or item.get("Description")),
        "severity": severity_of(item.get("Severity")),
        "status": {"PASS": Status.PASS, "FAIL": Status.FAIL}.get(item["Status"], Status.MANUAL),
        "remediation": clean(item.get("Resolution")),
    }


def _vulnerability(item: dict[str, Any]) -> dict[str, Any]:
    """One finding per CVE, grouped by package because upgrading the package is the fix."""
    package, fixed = item["PkgName"], clean(item.get("FixedVersion"))
    installed = clean(item.get("InstalledVersion"))
    return {
        "check_id": f"trivy-vuln-{package}",
        "title": f"Vulnerable package: {package}",
        "description": f"{item['VulnerabilityID']} in {package} {installed}. "
        f"{clean(item.get('Title'))}".strip(),
        "severity": severity_of(item.get("Severity")),
        "status": Status.FAIL,
        "remediation": f"Upgrade {package} to {fixed} or later and rebuild."
        if fixed
        else f"No fixed version of {package} yet. Remove it or limit access to it.",
    }


def _secret(item: dict[str, Any]) -> dict[str, Any]:
    """Trivy's `Match` field can hold part of the secret, so it is never copied."""
    return {
        "check_id": f"trivy-secret-{item['RuleID']}",
        "title": f"Secret in code or image: {clean(item.get('Title')) or item['RuleID']}",
        "description": f"Found at line {item.get('StartLine', '?')}. Value not shown.",
        "severity": severity_of(item.get("Severity")),
        "status": Status.FAIL,
        "remediation": "Revoke and rotate the secret, remove it from history, "
        "and load it from a secret manager.",
    }
