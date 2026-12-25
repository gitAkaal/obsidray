"""Microsoft Defender for Cloud assessments, as JSON.

Reads the REST list, `az security assessment list` and Resource Graph rows. Passed and
failed assessments both count. NotApplicable (exempt, or not assessed) goes to manual, so it
stays out of the score. `additionalData` is never read: it is free-form scanner detail.
"""

from __future__ import annotations

from collections.abc import Iterator

from obsidray.adapters.base import Intake, clean, first_record, severity_of
from obsidray.models import Finding, Platform, Status

ASSESSMENT_TYPE = "microsoft.security/assessments"
STATUSES = {
    "Healthy": Status.PASS,
    "Unhealthy": Status.FAIL,
    "NotApplicable": Status.MANUAL,
}


def _records(data: object) -> object:
    # The REST list wraps rows in "value", `az graph query` in "data".
    if isinstance(data, dict):
        return data.get("value") or data.get("data")
    return data


def _subscription(resource_id: str) -> str:
    parts = resource_id.split("/")
    return parts[2] if len(parts) > 2 and parts[1].lower() == "subscriptions" else ""


class DefenderAdapter:
    name = "defender"
    label = "Microsoft Defender for Cloud"

    def detect(self, data: object) -> bool:
        return clean(first_record(_records(data)).get("type")).lower() == ASSESSMENT_TYPE

    def parse(self, data: object, intake: Intake) -> Iterator[Finding]:
        def read(record: dict) -> Iterator[Finding]:
            # The CLI returns the fields at the top level, the other forms under "properties".
            properties = record.get("properties") or record
            status = properties["status"]
            code = status["code"]
            metadata = properties.get("metadata") or {}
            details = properties.get("resourceDetails") or {}
            resource = clean(details.get("id") or details.get("Id"))
            if not metadata.get("severity"):
                intake.warn(
                    "Defender gave no severity for some assessments, so they count as medium."
                )
            description = clean(status.get("description")) or clean(metadata.get("description"))
            if code == "NotApplicable":
                cause = clean(status.get("cause")) or "not given"
                description = f"Not applicable in Defender (cause: {cause}). {description}"
            yield intake.build(
                {
                    "source": self.name,
                    "platform": Platform.AZURE,
                    "check_id": clean(record["name"]),
                    "title": clean(properties["displayName"]),
                    "description": description,
                    "severity": severity_of(metadata.get("severity")),
                    "status": STATUSES[code],
                    "resource_id": resource,
                    "account": _subscription(clean(record.get("id")) or resource),
                    "region": "",
                    "remediation": clean(metadata.get("remediationDescription")),
                }
            )

        return intake.each(_records(data), read)
