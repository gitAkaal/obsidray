"""AWS Security Hub findings (ASFF): control checks, detections and vulnerable packages."""

from collections.abc import Iterator
from typing import Any

from obsidray.adapters.base import Intake, clean, first_record, severity_of, vulnerable_package
from obsidray.models import Area, Finding, Platform, Severity, Status

COMPLIANCE = {"PASSED": Status.PASS, "FAILED": Status.FAIL}
CONTAINER_RESOURCES = ("AwsEcr", "AwsEcs", "AwsEks", "Container")
ENVIRONMENT_TAGS = {"env", "environment", "stage"}
NO_FIX = "NotAvailable"
# The first part of a finding type, for the products that report events and not checks.
TYPE_AREAS = {
    "TTPs": Area.INCIDENT_RESPONSE,
    "Effects": Area.INCIDENT_RESPONSE,
    "Unusual Behaviors": Area.INCIDENT_RESPONSE,
    "Sensitive Data Identifications": Area.DATA,
}


class SecurityHubAdapter:
    name = "securityhub"
    label = "AWS Security Hub findings JSON (ASFF)"

    def detect(self, data: Any) -> bool:
        record = first_record(_records(data))
        return "SchemaVersion" in record and "ProductArn" in record

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]:
        def read(record: dict[str, Any]) -> Iterator[Finding]:
            if record.get("RecordState") == "ARCHIVED":
                intake.warn("Archived Security Hub findings are left out.")
                return
            if not record["Resources"]:
                raise ValueError("Resources is empty")
            service, checks = _checks(record)
            for resource in record["Resources"]:
                shared = _shared(record, resource)
                for check in checks:
                    yield intake.build(shared | check, service, _environment(resource))

        return intake.each(_records(data), read)


def _records(data: Any) -> Any:
    """The AWS CLI writes `Findings`; event exports write `findings` or a bare list."""
    if isinstance(data, dict):
        return data.get("Findings") or data.get("findings")
    return data


def _shared(record: dict[str, Any], resource: dict[str, Any]) -> dict[str, Any]:
    fix = (record.get("Remediation") or {}).get("Recommendation") or {}
    status, note = _status(record)
    severity = severity_of((record.get("Severity") or {}).get("Label"))
    if status is Status.PASS and severity is Severity.INFO:
        # Security Hub drops the severity of a passed control, and scores are weighted by it.
        severity = Severity.MEDIUM
    vulnerable = "/Vulnerabilities" in _type(record)
    in_container = clean(resource.get("Type")).startswith(CONTAINER_RESOURCES)
    return {
        "source": "securityhub",
        "platform": Platform.AWS,
        "area": (Area.CONTAINERS if in_container else Area.DEVSECOPS_IAC)
        if vulnerable
        else TYPE_AREAS.get(_type(record).split("/")[0]),
        "account": clean(record.get("AwsAccountId")),
        "region": clean(
            resource.get("Region") or record.get("Region") or record["ProductArn"].split(":")[3]
        ),
        "resource_id": resource["Id"],
        "description": f"{note}{clean(record.get('Description'))}",
        "severity": severity,
        "status": status,
        "control_tags": tuple((record.get("Compliance") or {}).get("RelatedRequirements") or ()),
        "remediation": f"{clean(fix.get('Text'))} {clean(fix.get('Url'))}".strip(),
    }


def _status(record: dict[str, Any]) -> tuple[Status, str]:
    """The status, and a note for the description when a person changed it."""
    workflow = (record.get("Workflow") or {}).get("Status")
    compliance = (record.get("Compliance") or {}).get("Status")
    if workflow == "SUPPRESSED":
        return Status.MANUAL, "Suppressed in Security Hub. "
    if compliance:
        return COMPLIANCE.get(compliance, Status.MANUAL), ""
    if workflow == "RESOLVED":
        return Status.MANUAL, "Marked resolved in Security Hub. "
    return Status.FAIL, ""


def _type(record: dict[str, Any]) -> str:
    return clean(next(iter(record.get("Types") or []), ""))


def _environment(resource: dict[str, Any]) -> str:
    """Values of the tags that say which environment a resource belongs to."""
    tags = resource.get("Tags") or {}
    return " ".join(clean(tags[key]) for key in tags if key.lower() in ENVIRONMENT_TAGS)


def _checks(record: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """The service a record is about, and the fields of every check it reports."""
    packages = [
        _package(record, vulnerability, package)
        for vulnerability in record.get("Vulnerabilities") or []
        for package in vulnerability.get("VulnerablePackages") or []
    ]
    if packages:
        return "", packages
    if (record.get("Compliance") or {}).get("Status"):
        return _control(record)
    return _detection(record)


def _package(
    record: dict[str, Any], vulnerability: dict[str, Any], package: dict[str, Any]
) -> dict[str, Any]:
    name, installed = package["Name"], clean(package.get("Version"))
    fixed = clean(package.get("FixedInVersion")).replace(NO_FIX, "")
    note = _status(record)[1]
    description = f"{note}{vulnerability['Id']} in {name} {installed}."
    return vulnerable_package("securityhub", name, fixed, description)


def _control(record: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    generator = record["GeneratorId"]
    check_id = clean(record["Compliance"].get("SecurityControlId")) or generator.split("/")[-1]
    if check_id[:1].isdigit():
        # CIS rules are only numbers, and the same number means another rule in each version.
        check_id = generator.rpartition("ruleset/")[2]
    service = check_id.rpartition(".")[0].rpartition(".")[2]
    return service, [{"check_id": check_id, "title": record["Title"]}]


def _detection(record: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """An event, such as one from GuardDuty. Its own title names the resource, so it is a detail."""
    product, kind = clean(record.get("ProductName")), _type(record).split("/")[-1]
    note = _status(record)[1]
    fields = {
        "check_id": kind or record["GeneratorId"],
        "title": f"{product}: {kind}" if product and kind else kind or record["Title"],
        "description": f"{note}{record['Title']}. {clean(record.get('Description'))}".strip(),
    }
    return product, [fields]
