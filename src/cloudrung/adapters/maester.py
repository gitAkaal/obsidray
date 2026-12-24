"""Maester (Microsoft 365) and CISA ScubaGear / ScubaGoggles JSON.

Checks the tenant has no licence for become `not_applicable_license`, never `fail`.
"""

import html
import re
from collections.abc import Iterator
from typing import Any

from cloudrung.adapters.base import Intake, clean, severity_of
from cloudrung.models import Finding, Platform, Severity, Status

LICENSE_CODE = "NotLicensed"
LICENSE_MISSING = re.compile(
    r"(?:not|n't)\s+(?:\w+\s+){0,2}licen[sc]ed|no\s+licen[sc]e"
    r"|does\s+not\s+have\s+[^.]{0,80}licen[sc]e",
    re.IGNORECASE,
)
LICENSE_NEEDED = re.compile(r"requires?\s+[^.]{0,80}licen[sc]e", re.IGNORECASE)
SCUBA_STATUSES = {"pass": Status.PASS, "fail": Status.FAIL, "warning": Status.FAIL}


class MaesterAdapter:
    name = "maester"
    label = "Maester, ScubaGear and ScubaGoggles JSON (licence-aware)"

    def detect(self, data: Any) -> bool:
        if not isinstance(data, dict):
            return False
        is_maester = isinstance(data.get("Tests"), list) and "TenantId" in data
        return is_maester or ("MetaData" in data and "Results" in data)

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]:
        read_all = _maester if "Tests" in data else _scuba
        return read_all(data, intake)


def _maester(data: dict[str, Any], intake: Intake) -> Iterator[Finding]:
    tenant = clean(data.get("TenantName") or data["TenantId"])
    return intake.each(
        data["Tests"],
        lambda test: [intake.build(_maester_fields(test, tenant), clean(test.get("Block")))],
    )


def _maester_fields(test: dict[str, Any], tenant: str) -> dict[str, Any]:
    detail = test.get("ResultDetail") or {}
    reason = clean(detail.get("SkippedReason"))
    help_url = test.get("HelpUrl")
    return {
        "source": MaesterAdapter.name,
        "platform": Platform.M365,
        "account": tenant,
        "resource_id": tenant,
        "check_id": clean(test.get("Id")) or test["Name"],
        "title": clean(test.get("Title")) or test["Name"],
        "description": reason or clean(detail.get("TestTitle")),
        "severity": severity_of(test.get("Severity")),
        "status": _maester_status(test["Result"], clean(detail.get("TestSkipped")), reason),
        "remediation": f"Follow the guidance at {help_url}" if help_url else "",
    }


def _maester_status(result: str, skip_code: str, reason: str) -> Status:
    if result == "Passed":
        return Status.PASS
    if result == "Failed":
        return Status.FAIL
    if skip_code:
        unlicensed = skip_code.startswith(LICENSE_CODE)
    else:
        unlicensed = LICENSE_MISSING.search(reason) or LICENSE_NEEDED.search(reason)
    return Status.NOT_APPLICABLE_LICENSE if unlicensed else Status.MANUAL


def _scuba(data: dict[str, Any], intake: Intake) -> Iterator[Finding]:
    meta = data["MetaData"]
    tenant = clean(meta.get("DisplayName") or meta.get("DomainName") or meta.get("TenantId"))

    def read_group(group: dict[str, Any]) -> Iterator[Finding]:
        service = clean(group.get("GroupName"))
        return intake.each(
            group["Controls"],
            lambda control: [intake.build(_scuba_fields(control, tenant), service)],
        )

    results = data["Results"]
    for groups in results.values() if isinstance(results, dict) else [results]:
        yield from intake.each(groups, read_group)


def _scuba_fields(control: dict[str, Any], tenant: str) -> dict[str, Any]:
    control_id = control["Control ID"]
    detail = _plain(control.get("Details"))
    mandatory = clean(control.get("Criticality")).lower().startswith("shall")
    return {
        "source": MaesterAdapter.name,
        "platform": Platform.GOOGLE_WORKSPACE if control_id.startswith("GWS") else Platform.M365,
        "account": tenant,
        "resource_id": tenant,
        "check_id": control_id,
        "title": _plain(control["Requirement"].split("<div")[0]),
        "description": detail,
        "severity": Severity.HIGH if mandatory else Severity.MEDIUM,
        "status": _scuba_status(clean(control["Result"]).lower(), detail),
        "remediation": f"Apply CISA SCuBA baseline policy {control_id} in the admin console.",
    }


def _scuba_status(result: str, detail: str) -> Status:
    """A note that a feature needs a licence does not excuse a failure; a missing one does."""
    status = SCUBA_STATUSES.get(result, Status.MANUAL)
    if status is not Status.PASS and LICENSE_MISSING.search(detail):
        return Status.NOT_APPLICABLE_LICENSE
    return status


def _plain(value: Any) -> str:
    """The Scuba tools put HTML tags and entities in their text fields."""
    text = html.unescape(re.sub(r"<[^>]+>", " ", clean(value)))
    return re.sub(r"\s+", " ", text).strip()
