"""Collapse repeated findings of one check into one group."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cached_property

from cloudrung.models import Area, Finding, Platform, Status


@dataclass(frozen=True)
class CheckGroup:
    platform: Platform
    check_id: str
    area: Area
    findings: tuple[Finding, ...]

    @property
    def key(self) -> str:
        return f"{self.platform}:{self.check_id}:{self.area}"

    @cached_property
    def passed(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.status is Status.PASS)

    @cached_property
    def failed(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.status is Status.FAIL)

    @property
    def pass_share(self) -> float | None:
        """Share of passes among passes and fails; None when the check gave neither."""
        tested = len(self.passed) + len(self.failed)
        return len(self.passed) / tested if tested else None


def group_findings(findings: Iterable[Finding]) -> list[CheckGroup]:
    grouped: dict[tuple[Platform, str, Area], list[Finding]] = defaultdict(list)
    for finding in findings:
        grouped[finding.platform, finding.check_id, finding.area].append(finding)
    return [CheckGroup(*key, tuple(members)) for key, members in sorted(grouped.items())]
