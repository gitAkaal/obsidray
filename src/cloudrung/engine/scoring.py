"""Maturity scores from 0 to 5, per area, per platform and overall."""

from collections.abc import Iterable, Sequence
from math import floor
from statistics import median_low

from cloudrung.engine.groups import CheckGroup
from cloudrung.models import (
    Answer,
    AnsweredQuestion,
    Area,
    AreaScore,
    Confidence,
    OverallScore,
    Platform,
    PlatformScore,
    Status,
)
from cloudrung.resources import AreaInfo, Weights

MAX_SCORE = 5
ANSWER_SHARE = {Answer.YES: 1.0, Answer.PARTIAL: 0.5, Answer.NO: 0.0}
CONFIDENCE_ORDER = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)
NO_DATA = "No data"
FLOOR_NOTE = "The scanner reported failures only, so this score is a floor."


def score_areas(
    groups: Sequence[CheckGroup],
    answers: Sequence[AnsweredQuestion],
    areas: dict[Area, AreaInfo],
    weights: Weights,
) -> tuple[AreaScore, ...]:
    passing_sources = {finding.source for group in groups for finding in group.passed}
    return tuple(
        _score_area(
            area,
            areas[area],
            [group for group in groups if group.area is area],
            [a.answer for a in answers if a.question.area is area],
            passing_sources,
            weights,
        )
        for area in Area
    )


def score_overall(areas: Iterable[AreaScore], weights: Weights) -> OverallScore:
    """Weighted mean of the areas that have a score."""
    scored = [area for area in areas if area.score is not None and area.confidence]
    pairs = [(area.score, weights.area_weights[area.area]) for area in scored]
    score = _weighted_mean(pairs)
    if score is None:
        return OverallScore(score=None, level=NO_DATA, confidence=None, areas_with_data=0)
    confidence = CONFIDENCE_ORDER[
        median_low(CONFIDENCE_ORDER.index(area.confidence) for area in scored)
    ]
    if len(scored) < weights.confidence.min_areas_overall:
        confidence = Confidence.LOW
    return OverallScore(
        score=round(score, 1),
        level=_level(score, weights),
        confidence=confidence,
        areas_with_data=len(scored),
    )


def score_platforms(groups: Sequence[CheckGroup], weights: Weights) -> tuple[PlatformScore, ...]:
    """Automated scores per platform. The questionnaire covers the organisation, not a platform."""
    present = {group.platform for group in groups}
    return tuple(
        _score_platform(platform, [g for g in groups if g.platform is platform], weights)
        for platform in Platform
        if platform in present
    )


def _score_platform(
    platform: Platform, groups: list[CheckGroup], weights: Weights
) -> PlatformScore:
    scores = {
        area: _automated_score([group for group in groups if group.area is area], weights)
        for area in Area
    }
    overall = _weighted_mean(
        (score, weights.area_weights[area]) for area, score in scores.items() if score is not None
    )
    return PlatformScore(
        platform=platform,
        score=_rounded(overall),
        areas={area: _rounded(score) for area, score in scores.items()},
        passed=sum(len(group.passed) for group in groups),
        failed=sum(len(group.failed) for group in groups),
        license_skipped=_count(groups, Status.NOT_APPLICABLE_LICENSE),
    )


def _score_area(  # noqa: PLR0913 - one call site, and each argument is separate evidence
    area: Area,
    info: AreaInfo,
    groups: list[CheckGroup],
    answers: list[Answer],
    passing_sources: set[str],
    weights: Weights,
) -> AreaScore:
    automated = _automated_score(groups, weights)
    shares = [ANSWER_SHARE[answer] for answer in answers if answer in ANSWER_SHARE]
    questionnaire = MAX_SCORE * sum(shares) / len(shares) if shares else None
    score = _blend(automated, questionnaire, weights)
    tested = [group for group in groups if group.pass_share is not None]
    sources = {f.source for group in tested for f in (*group.passed, *group.failed)}
    failures_only = bool(sources) and not sources & passing_sources
    passed = sum(len(group.passed) for group in groups)
    failed = sum(len(group.failed) for group in groups)
    return AreaScore(
        area=area,
        label=info.label,
        summary=info.summary,
        refs=info.refs,
        score=_rounded(score),
        level=NO_DATA if score is None else _level(score, weights),
        confidence=_confidence(len(tested), len(shares), failures_only, weights),
        automated_score=_rounded(automated),
        questionnaire_score=_rounded(questionnaire),
        pass_rate=round(passed / (passed + failed), 3) if tested else None,
        checks=len(tested),
        passed=passed,
        failed=failed,
        manual=_count(groups, Status.MANUAL),
        license_skipped=_count(groups, Status.NOT_APPLICABLE_LICENSE),
        answers=len(shares),
        note=FLOOR_NOTE if failures_only else "",
    )


def _automated_score(groups: Iterable[CheckGroup], weights: Weights) -> float | None:
    """Mean pass share over distinct checks, weighted by severity.

    Each check counts once, so 300 copies of one finding do not drown the other checks.
    """
    return _weighted_mean(
        (MAX_SCORE * group.pass_share, _group_weight(group, weights))
        for group in groups
        if group.pass_share is not None
    )


def _group_weight(group: CheckGroup, weights: Weights) -> float:
    return max(weights.severity_weight[finding.severity] for finding in group.findings)


def _blend(automated: float | None, questionnaire: float | None, weights: Weights) -> float | None:
    parts = ((automated, weights.blend.automated), (questionnaire, weights.blend.questionnaire))
    return _weighted_mean((score, weight) for score, weight in parts if score is not None)


def _confidence(
    checks: int, answers: int, failures_only: bool, weights: Weights
) -> Confidence | None:
    signals = checks + answers
    if signals == 0:
        return None
    if signals < weights.confidence.medium_signals or failures_only:
        return Confidence.LOW
    both_kinds = checks > 0 and answers > 0
    if signals >= weights.confidence.high_signals and both_kinds:
        return Confidence.HIGH
    return Confidence.MEDIUM


def _weighted_mean(pairs: Iterable[tuple[float, float]]) -> float | None:
    known = list(pairs)
    total = sum(weight for _, weight in known)
    return sum(value * weight for value, weight in known) / total if total else None


def _level(score: float, weights: Weights) -> str:
    return weights.levels[floor(round(score, 1))]


def _rounded(score: float | None) -> float | None:
    return None if score is None else round(score, 1)


def _count(groups: Iterable[CheckGroup], status: Status) -> int:
    return sum(finding.status is status for group in groups for finding in group.findings)
