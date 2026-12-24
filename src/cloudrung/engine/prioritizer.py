"""The "What to Fix Next" list: one item per failing check or missing process, ranked."""

from collections.abc import Iterable, Mapping, Sequence
from math import log2, sqrt

from cloudrung.engine.compliance import PROCESS_PLATFORM, ROADMAP_ANSWERS, process_key
from cloudrung.engine.groups import CheckGroup
from cloudrung.models import (
    AnsweredQuestion,
    AreaScore,
    Environment,
    Exposure,
    RoadmapItem,
    ScoreBreakdown,
)
from cloudrung.resources import Weights

SAMPLE_SIZE = 5


def build_roadmap(
    groups: Iterable[CheckGroup],
    answers: Iterable[AnsweredQuestion],
    areas: Sequence[AreaScore],
    controls: Mapping[str, tuple[str, ...]],
    weights: Weights,
) -> tuple[RoadmapItem, ...]:
    drafts = [_scanner_item(group, weights) for group in groups if group.failed]
    drafts += [_process_item(a) for a in answers if a.answer in ROADMAP_ANSWERS]
    scores = {area.area: area.score for area in areas}
    for draft in drafts:
        draft["controls"] = controls.get(draft["key"], ())
        breakdown = _breakdown(draft, scores[draft["area"]], weights)
        draft |= {"breakdown": breakdown, "priority_score": priority_score(breakdown)}
    drafts.sort(key=lambda d: (-d["priority_score"], d["platform"], d["check_id"], d["area"]))
    return tuple(RoadmapItem(rank=rank, **draft) for rank, draft in enumerate(drafts, start=1))


def priority_score(breakdown: ScoreBreakdown) -> float:
    value = (
        breakdown.severity_weight
        * breakdown.exposure_multiplier
        * breakdown.env_multiplier
        * breakdown.compliance_fanout
        * breakdown.area_gap_weight
        * breakdown.affected_multiplier
    )
    return round(value / sqrt(breakdown.effort_hours), 2)


def _breakdown(draft: dict, area_score: float | None, weights: Weights) -> ScoreBreakdown:
    fanout, gap = weights.compliance_fanout, weights.area_gap_weight
    affected, doublings = weights.affected_multiplier, log2(max(draft["affected_count"], 1))
    missing_levels = 0 if area_score is None else 5 - area_score
    return ScoreBreakdown(
        severity_weight=weights.severity_weight[draft["severity"]],
        exposure_multiplier=weights.exposure_multiplier[draft["exposure"]],
        env_multiplier=weights.env_multiplier[draft["environment"]],
        compliance_fanout=round(
            min(fanout.base + fanout.per_control * len(draft["controls"]), fanout.max), 2
        ),
        area_gap_weight=round(gap.base + gap.per_missing_level * missing_levels, 2),
        affected_multiplier=round(min(1 + affected.per_doubling * doublings, affected.max), 2),
        effort_hours=max(draft["effort_hours"], weights.min_effort_hours),
    )


def _scanner_item(group: CheckGroup, weights: Weights) -> dict:
    """Take the worst case over the failing resources, and count each resource once."""
    failed = group.failed
    resources = {(f.account, f.region, f.resource_id or f.id): f.resource_id for f in failed}
    first = failed[0]
    return {
        "key": group.key,
        "kind": "scanner",
        "platform": group.platform.value,
        "check_id": group.check_id,
        "area": group.area,
        "title": f"Failing: {first.title}",
        "description": first.description,
        "severity": max((f.severity for f in failed), key=weights.severity_weight.__getitem__),
        "exposure": max((f.exposure for f in failed), key=weights.exposure_multiplier.__getitem__),
        "environment": max((f.environment for f in failed), key=weights.env_multiplier.__getitem__),
        "effort_hours": max(f.effort_hours for f in failed),
        "remediation": next((f.remediation for f in failed if f.remediation), ""),
        "affected_count": len(resources),
        "sample_resources": tuple(filter(None, resources.values()))[:SAMPLE_SIZE],
        "sources": tuple(sorted({f.source for f in failed})),
    }


def _process_item(answered: AnsweredQuestion) -> dict:
    question = answered.question
    return {
        "key": process_key(answered),
        "kind": "process",
        "platform": PROCESS_PLATFORM,
        "check_id": question.id,
        "area": question.area,
        "title": question.action,
        "description": f"{question.text} Answer: {answered.answer}.",
        "severity": question.severity,
        "exposure": Exposure.UNKNOWN,
        "environment": Environment.UNKNOWN,
        "effort_hours": question.effort_hours,
        "remediation": question.remediation,
        "affected_count": 0,
        "sample_resources": (),
        "sources": ("questionnaire",),
    }
