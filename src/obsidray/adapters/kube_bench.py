"""kube-bench JSON: the CIS Kubernetes benchmark, checked on each kind of node."""

from collections.abc import Iterator
from typing import Any

from obsidray.adapters.base import Intake, clean, first_record
from obsidray.models import Finding, Platform, Severity, Status

STATUSES = {"PASS": Status.PASS, "FAIL": Status.FAIL}


class KubeBenchAdapter:
    name = "kube-bench"
    label = "kube-bench JSON (CIS Kubernetes benchmark)"

    def detect(self, data: Any) -> bool:
        report = first_record(_reports(data))
        return "node_type" in report and "tests" in report

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]:
        intake.warn("kube-bench gives no severity, so its checks count as medium.")

        def read(report: dict[str, Any]) -> Iterator[Finding]:
            node = clean(report["node_type"])
            return intake.each(report["tests"], lambda group: _group(group, node, intake))

        return intake.each(_reports(data), read)


def _reports(data: Any) -> Any:
    """One report per node type: under `Controls`, as a bare list, or a single one."""
    return data.get("Controls", [data]) if isinstance(data, dict) else data


def _group(group: dict[str, Any], node: str, intake: Intake) -> Iterator[Finding]:
    section = clean(group.get("desc"))
    return intake.each(
        group.get("results") or [], lambda check: [_finding(check, node, section, intake)]
    )


def _finding(check: dict[str, Any], node: str, section: str, intake: Intake) -> Finding:
    """Audit commands and their output can hold secrets, so they are never copied."""
    fields = {
        "source": "kube-bench",
        "platform": Platform.KUBERNETES,
        "account": "",
        "resource_id": node,
        "check_id": f"kube-bench-{check['test_number']}",
        "title": check["test_desc"],
        "description": f"{section or 'Benchmark check'}, on {node} nodes.",
        "severity": Severity.MEDIUM,
        "status": STATUSES.get(check["status"], Status.MANUAL),
        "remediation": clean(check.get("remediation")),
    }
    return intake.build(fields)
