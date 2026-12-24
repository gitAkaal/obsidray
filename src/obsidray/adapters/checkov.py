"""Checkov JSON: infrastructure code, container files, pipelines and secrets."""

import hashlib
from collections.abc import Iterator
from typing import Any

from obsidray.adapters.base import LEAKED_VALUE_REMEDY, Intake, clean, first_record, severity_of
from obsidray.models import Area, Finding, Platform, Status

CONTAINER_TYPES = {"dockerfile", "kubernetes", "helm", "kustomize"}
STATUSES = {
    "passed_checks": Status.PASS,
    "failed_checks": Status.FAIL,
    "skipped_checks": Status.MANUAL,
}


class CheckovAdapter:
    name = "checkov"
    label = "Checkov JSON (Terraform, CloudFormation, Kubernetes, Dockerfile and more)"

    def detect(self, data: Any) -> bool:
        """One report, a list with one per file type, or the bare counts of an empty scan."""
        report = data if isinstance(data, dict) else first_record(data)
        return "checkov_version" in report or ("check_type" in report and "results" in report)

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]:
        def read(report: dict[str, Any]) -> Iterator[Finding]:
            return _report(report, intake) if "check_type" in report else iter(())

        return intake.each(data if isinstance(data, list) else [data], read)


def _report(report: dict[str, Any], intake: Intake) -> Iterator[Finding]:
    kind, results = clean(report["check_type"]), report["results"]
    if "passed_checks" not in results:
        intake.warn(
            "Checkov ran with --quiet, which leaves out passed checks, so the scores are too "
            "low. Run it again without --quiet."
        )
    if results.get("parsing_errors"):
        intake.warn(f"Checkov could not read {len(results['parsing_errors'])} {kind} file(s).")
    for key, status in STATUSES.items():
        yield from intake.each(
            results.get(key) or [],
            lambda check, status=status: [_finding(check, kind, status, intake)],
        )


def _finding(check: dict[str, Any], kind: str, status: Status, intake: Intake) -> Finding:
    """Code blocks and evaluated values can hold secrets, so they are never copied."""
    if not check.get("severity"):
        intake.warn("Checkov gave no severity for some checks, so they count as medium.")
    path = clean(check["file_path"])
    # Keeps equal paths in different repositories apart. Hashed, as a folder can name a person.
    root = clean(check.get("file_abs_path")).replace("\\", "/").removesuffix(path)
    lines = "-".join(str(line) for line in check.get("file_line_range") or [])
    skipped = "Skipped in Checkov. " if status is Status.MANUAL else ""
    guideline = clean(check.get("guideline"))
    fields = {
        "source": "checkov",
        "platform": Platform.IAC,
        "account": hashlib.sha256(root.encode()).hexdigest()[:16] if root else "",
        "area": Area.CONTAINERS if kind in CONTAINER_TYPES else None,
        "resource_id": f"{path}:{check['resource']}",
        "check_id": check["check_id"],
        "title": check["check_name"],
        "description": f"{skipped}Found in {path}, lines {lines or 'unknown'}.",
        "severity": severity_of(check.get("severity")),
        "status": status,
        "remediation": f"See {guideline}" if guideline else "",
    }
    if kind == "secrets":
        # Here `resource` is a hash of the secret.
        fields |= {
            "resource_id": path,
            "title": f"Secret in code: {check['check_name']}",
            "remediation": LEAKED_VALUE_REMEDY,
        }
    return intake.build(fields, context=path)
