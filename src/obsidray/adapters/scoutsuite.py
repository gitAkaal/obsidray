"""ScoutSuite results (`scoutsuite_results_*.js`; the JavaScript prefix is already stripped)."""

import re
from collections.abc import Iterator
from typing import Any

from obsidray.adapters.base import Intake, clean
from obsidray.models import Finding, Platform, Severity, Status

PLATFORMS = {
    "aws": Platform.AWS,
    "azure": Platform.AZURE,
    "gcp": Platform.GCP,
    "aliyun": Platform.ALIBABA,
    "oci": Platform.OCI,
}
SEVERITIES = {"danger": Severity.HIGH, "warning": Severity.MEDIUM}
REGION = re.compile(r"\bregions\.([a-z0-9-]+)")
# Each checked resource becomes a finding, so a corrupt total could use up all memory.
MAX_CHECKED = 1_000_000


class ScoutSuiteAdapter:
    name = "scoutsuite"
    label = "ScoutSuite results JS/JSON"

    def detect(self, data: Any) -> bool:
        return isinstance(data, dict) and "provider_code" in data and "services" in data

    def parse(self, data: Any, intake: Intake) -> Iterator[Finding]:
        platform = PLATFORMS.get(data["provider_code"])
        if platform is None:
            intake.warn(f"ScoutSuite provider '{data['provider_code']}' is not supported")
            return
        base = {
            "source": self.name,
            "platform": platform,
            "account": clean(data.get("account_id")),
        }

        total = 0

        def read_service(entry: tuple[str, dict[str, Any] | None]) -> Iterator[Finding]:
            service, content = entry

            def read_rule(entry: tuple[str, dict[str, Any]]) -> Iterator[Finding]:
                nonlocal total
                rule_id, rule = entry
                checked = rule.get("checked_items") or 0
                size = max(checked, len(rule.get("items") or []))
                # A rule that is too large on its own is refused by _rule_results and costs nothing.
                if checked <= MAX_CHECKED:
                    if total + size > MAX_CHECKED:
                        raise ValueError(f"more than {MAX_CHECKED:,} checked items in the file")
                    total += size
                for fields in _rule_results(rule):
                    yield intake.build({**base, "check_id": rule_id, **fields}, service)

            return intake.each(((content or {}).get("findings") or {}).items(), read_rule)

        yield from intake.each(data["services"].items(), read_service)


def _rule_results(rule: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """One failure per flagged item, plus the unnamed resources that were checked and passed."""
    checked, flagged = rule.get("checked_items") or 0, rule.get("flagged_items") or 0
    if flagged < 0:
        raise ValueError("flagged_items is negative")
    if checked > MAX_CHECKED:
        raise ValueError(f"checked_items is too large (over {MAX_CHECKED:,})")
    shared = {
        "title": rule["description"],
        "severity": SEVERITIES.get(clean(rule.get("level")), Severity.MEDIUM),
        "remediation": clean(rule.get("remediation")),
    }
    for item in rule.get("items") or []:
        region = REGION.search(item)
        yield {
            **shared,
            "status": Status.FAIL,
            "resource_id": item,
            "region": region.group(1) if region else "",
            "description": clean(rule.get("rationale")),
        }
    for number in range(flagged + 1, checked + 1):
        yield {
            **shared,
            "status": Status.PASS,
            "description": f"Checked resource {number} of {checked}; ScoutSuite does not name it",
        }
