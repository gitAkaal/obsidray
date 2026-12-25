"""Prowler: OCSF JSON (v4 and later) and the older native JSON."""

from collections.abc import Iterator
from typing import Any

from obsidray.adapters.base import Intake, clean, first_record, severity_of
from obsidray.models import Exposure, Finding, Platform, Status

PLATFORMS = {
    "aws": Platform.AWS,
    "azure": Platform.AZURE,
    "gcp": Platform.GCP,
    "kubernetes": Platform.KUBERNETES,
    "image": Platform.KUBERNETES,
    "m365": Platform.M365,
    "microsoft365": Platform.M365,
    "googleworkspace": Platform.GOOGLE_WORKSPACE,
    "google_workspace": Platform.GOOGLE_WORKSPACE,
    "oraclecloud": Platform.OCI,
    "oci": Platform.OCI,
    "alibabacloud": Platform.ALIBABA,
    "alibaba": Platform.ALIBABA,
    "iac": Platform.IAC,
    "github": Platform.IAC,
    "llm": Platform.AI,
}
STATUSES = {"PASS": Status.PASS, "FAIL": Status.FAIL, "MANUAL": Status.MANUAL}


class ProwlerAdapter:
    name = "prowler"
    label = "Prowler JSON (OCSF and older native format)"

    def detect(self, data: Any) -> bool:
        record = first_record(data)
        if "CheckID" in record and "Provider" in record:
            return True
        metadata = record.get("metadata")
        product = metadata.get("product") if isinstance(metadata, dict) else None
        name = product.get("name") if isinstance(product, dict) else None
        return "finding_info" in record and clean(name).lower() == "prowler"

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]:
        def read(record: dict[str, Any]) -> Iterator[Finding]:
            read_fields = _read_ocsf if "finding_info" in record else _read_native
            provider, fields, service, context = read_fields(record)
            platform = PLATFORMS.get(provider.lower())
            if platform is None:
                intake.warn(f"Prowler provider '{provider}' is not supported; checks skipped")
                return
            intake.scan_dates.add(clean(record.get("time_dt") or record.get("AssessmentStartTime")))
            fields |= {"source": self.name, "platform": platform}
            yield intake.build(fields, service, context)

        return intake.each(data, read)


def _read_ocsf(record: dict[str, Any]) -> tuple[str, dict[str, Any], str, str]:
    info = record["finding_info"]
    cloud = record.get("cloud") or {}
    unmapped = record.get("unmapped") or {}
    resource = (record.get("resources") or [{}])[0]
    account = cloud.get("account") or {}
    fields = {
        "account": clean(account.get("uid") or unmapped.get("provider_uid")),
        "region": clean(resource.get("region") or cloud.get("region")),
        "resource_id": clean(resource.get("uid") or resource.get("name")),
        "check_id": record["metadata"]["event_code"],
        "title": info["title"],
        "description": clean(record.get("status_detail") or info.get("desc")),
        "severity": severity_of(record.get("severity")),
        "status": STATUSES[record["status_code"].upper()],
        "remediation": clean((record.get("remediation") or {}).get("desc")),
        "control_tags": _tags(unmapped.get("compliance")),
    }
    if clean(record.get("status")).lower() == "suppressed":
        fields["status"] = Status.MANUAL
        fields["description"] = f"Muted in Prowler. {fields['description']}"
    if "internet-exposed" in (unmapped.get("categories") or []):
        fields["exposure"] = Exposure.INTERNET
    context = [account.get("name"), resource.get("namespace"), *(resource.get("labels") or [])]
    service = clean((resource.get("group") or {}).get("name"))
    # Prowler writes no `cloud` block for Kubernetes.
    missing = "" if cloud else "kubernetes"
    provider = clean(cloud.get("provider") or unmapped.get("provider") or missing)
    return provider, fields, service, " ".join(map(clean, context))


def _read_native(record: dict[str, Any]) -> tuple[str, dict[str, Any], str, str]:
    remediation = (record.get("Remediation") or {}).get("Recommendation") or {}
    fields = {
        "account": clean(record.get("AccountId")),
        "region": clean(record.get("Region")),
        "resource_id": clean(record.get("ResourceArn") or record.get("ResourceId")),
        "check_id": record["CheckID"],
        "title": record["CheckTitle"],
        "description": clean(record.get("StatusExtended") or record.get("Description")),
        "severity": severity_of(record.get("Severity")),
        "status": STATUSES[record["Status"].upper()],
        "remediation": clean(remediation.get("Text")),
        "control_tags": _tags(record.get("Compliance")),
    }
    return clean(record["Provider"]), fields, clean(record.get("ServiceName")), ""


def _tags(compliance: dict[str, list[str]] | None) -> tuple[str, ...]:
    return tuple(
        f"{framework}:{control}"
        for framework, controls in (compliance or {}).items()
        for control in controls
    )
