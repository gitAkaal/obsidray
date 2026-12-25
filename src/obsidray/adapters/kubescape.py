"""Kubescape JSON (`--format json`): one finding per control per resource."""

from collections.abc import Iterator
from typing import Any

from obsidray.adapters.base import Intake, clean, severity_of
from obsidray.models import Finding, Platform, Severity, Status

STATUSES = {"passed": Status.PASS, "failed": Status.FAIL}
# Kubescape's own limits for turning a control's score factor into a severity.
SCORE_FLOORS = ((9, Severity.CRITICAL), (7, Severity.HIGH), (4, Severity.MEDIUM), (1, Severity.LOW))


class KubescapeAdapter:
    name = "kubescape"
    label = "Kubescape JSON (Kubernetes clusters and manifests)"

    def detect(self, data: Any) -> bool:
        if not isinstance(data, dict):
            return False
        return "summaryDetails" in data and ("results" in data or "reportGUID" in data)

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]:
        if not data.get("results"):
            intake.warn("The Kubescape report has no results per resource, so nothing was read.")
        account = clean(data.get("clusterName"))
        summaries = data["summaryDetails"].get("controls") or {}
        objects = {
            item["resourceID"]: item.get("object")
            for item in data.get("resources") or []
            if isinstance(item, dict) and "resourceID" in item
        }

        def read(result: dict[str, Any]) -> Iterator[Finding]:
            resource_id = result["resourceID"]
            namespace, name = _identity(resource_id, objects.get(resource_id))
            shared = {
                "source": "kubescape",
                "platform": Platform.KUBERNETES,
                "account": account,
                "resource_id": name,
            }

            def finding(control: dict[str, Any]) -> list[Finding]:
                summary = summaries.get(control["controlID"]) or {}
                fields = shared | _control(control, summary, intake)
                return [intake.build(fields, context=namespace)]

            return intake.each(result.get("controls") or [], finding)

        return intake.each(data.get("results") or [], read)


def _identity(resource_id: str, resource: dict[str, Any] | None) -> tuple[str, str]:
    """Namespace and `namespace/Kind/name`. Only these are read from the raw object."""
    resource = resource or {}
    meta = resource.get("metadata") or resource
    parts = (clean(meta.get("namespace")), clean(resource.get("kind")), clean(meta.get("name")))
    if not (parts[1] and parts[2]):
        # The ID is `group/version/namespace/Kind/name`.
        split = resource_id.split("/")
        if len(split) != 5:
            return "", resource_id
        parts = tuple(split[2:])
    return parts[0], "/".join(part for part in parts if part)


def _control(control: dict[str, Any], summary: dict[str, Any], intake: Intake) -> dict[str, Any]:
    """`evidence` and rule paths hold real configuration values, so they are never copied."""
    check_id = control["controlID"]
    return {
        "check_id": check_id,
        "title": control.get("name") or summary["name"],
        "description": f"Kubescape control {check_id}.",
        "severity": _severity(control, summary, intake),
        "status": _status(control["status"]),
        "remediation": f"Follow the Kubescape guidance for control {check_id}.",
    }


def _status(status: dict[str, Any]) -> Status:
    # Kubescape also says "passed" for an accepted exception or a check that did not apply.
    if status.get("status") == "passed" and status.get("subStatus"):
        return Status.MANUAL
    return STATUSES.get(status.get("status"), Status.MANUAL)


def _severity(control: dict[str, Any], summary: dict[str, Any], intake: Intake) -> Severity:
    word = clean(control.get("severity"))
    if word and word != "Unknown":
        return severity_of(word)
    score = summary.get("scoreFactor") or 0
    for floor, severity in SCORE_FLOORS:
        if score >= floor:
            return severity
    intake.warn("Kubescape gave no severity for some controls, so they count as medium.")
    return Severity.MEDIUM
