"""Grouping, scoring, ranking, control readiness and the retention harmonizer."""

import pytest

from obsidray.engine.compliance import assess_packs, collect_evidence, controls_by_item
from obsidray.engine.groups import group_findings
from obsidray.engine.prioritizer import build_roadmap
from obsidray.engine.retention import harmonize, regional_views
from obsidray.engine.scoring import FLOOR_NOTE, NO_DATA, score_areas, score_overall
from obsidray.models import (
    Answer,
    AnsweredQuestion,
    Area,
    Confidence,
    ControlStatus,
    Finding,
    Pack,
    Question,
)
from obsidray.resources import load_mapping, load_weights, select_packs

WEIGHTS = load_weights()
AREAS = load_mapping().areas


def finding(check_id="root_mfa", status="fail", **changes):
    fields = {
        "id": f"{check_id}-{changes.get('resource_id', '')}",
        "source": "prowler",
        "platform": "aws",
        "check_id": check_id,
        "title": check_id.replace("_", " "),
        "area": "identity",
        "severity": "high",
        "status": status,
        "exposure": "unknown",
        "environment": "unknown",
        "effort_hours": 2,
    }
    return Finding(**fields | changes)


def answered(answer, question_id="mfa", area="identity", severity="high"):
    question = Question(
        id=question_id,
        area=area,
        text="Is MFA on?",
        action="Turn on MFA",
        remediation="Do it.",
        severity=severity,
        effort_hours=4,
    )
    return AnsweredQuestion(question=question, answer=answer)


def scores(findings=(), answers=()):
    return score_areas(group_findings(findings), answers, AREAS, WEIGHTS)


def identity(findings=(), answers=()):
    return next(s for s in scores(findings, answers) if s.area is Area.IDENTITY)


def roadmap(findings=(), answers=(), controls=None):
    areas = scores(findings, answers)
    return build_roadmap(group_findings(findings), answers, areas, controls or {}, WEIGHTS)


def pack(**control):
    return Pack(
        id="demo",
        name="Demo",
        region="Test",
        version="1",
        reviewed="2026-01-01",
        summary="s",
        sources=[{"title": "t", "url": "https://example.com"}],
        controls=[{"id": "c1", "title": "t", "summary": "s", **control}],
    )


def control_status(control, findings=(), answers=()):
    evidence = collect_evidence([pack(**control)], group_findings(findings), answers)
    return assess_packs(evidence)[0].controls[0].status


def test_repeated_findings_become_one_roadmap_item():
    items = roadmap([finding(resource_id=f"user-{n}") for n in range(300)])
    assert len(items) == 1
    assert items[0].affected_count == 300
    assert items[0].sample_resources == tuple(f"user-{n}" for n in range(5))


def test_same_resource_from_two_scanners_counts_once():
    same = [finding(resource_id="r"), finding(resource_id="r", source="trivy")]
    [item] = roadmap(same)
    assert item.affected_count == 1
    assert item.sources == ("prowler", "trivy")


def test_priority_score_follows_the_published_formula():
    findings = [finding(severity="critical", exposure="internet", environment="prod")]
    controls = {"aws:root_mfa:identity": ("iso:a", "soc:b", "rbi:c")}
    [item] = roadmap(findings, controls=controls)
    # 10 critical * 1.5 internet * 1.3 prod * 1.3 for 3 controls * 2.0 for an area at 0,
    # over the square root of 2 h
    assert item.priority_score == pytest.approx(35.85)
    assert item.controls == controls[item.key]


def test_ranking_puts_the_exposed_production_risk_first():
    items = roadmap(
        [
            finding("dev_box", severity="high", environment="dev"),
            finding("open_admin", severity="high", exposure="internet", environment="prod"),
            finding("slow_fix", severity="high", effort_hours=40),
        ]
    )
    assert [item.check_id for item in items] == ["open_admin", "dev_box", "slow_fix"]
    assert [item.rank for item in items] == [1, 2, 3]


def test_more_affected_resources_never_rank_lower():
    counts = (1, 2, 9, 100, 312, 5000)
    items = roadmap([finding(f"check_{n}", resource_id=f"r{i}") for n in counts for i in range(n)])
    by_count = sorted(items, key=lambda item: item.affected_count)
    scores_by_count = [item.priority_score for item in by_count]
    assert scores_by_count == sorted(scores_by_count)
    multipliers = [item.breakdown.affected_multiplier for item in by_count]
    assert multipliers == [1.0, 1.15, 1.48, 2.0, 2.0, 2.0]


def test_a_failing_check_says_so_and_a_process_action_keeps_its_words():
    items = roadmap([finding(title="Root user has MFA enabled")], [answered(Answer.NO)])
    assert {item.title for item in items} == {
        "Failing: Root user has MFA enabled",
        "Turn on MFA",
    }


def test_only_no_and_partial_answers_become_process_items():
    answers = [answered(answer, f"q_{answer}") for answer in Answer]
    assert {item.check_id for item in roadmap(answers=answers)} == {"q_no", "q_partial"}


def test_license_skipped_checks_do_not_lower_the_score():
    tested = [finding("a", "pass"), finding("b", "fail")]
    skipped = [finding(f"p2_{n}", "not_applicable_license") for n in range(20)]
    before, after = identity(tested), identity(tested + skipped)
    assert before.score == after.score == 2.5
    assert after.checks == 2
    assert after.license_skipped == 20
    assert len(roadmap(tested + skipped)) == 1


def test_one_noisy_check_does_not_drown_the_others():
    noisy = [finding("noisy", "fail", resource_id=str(n)) for n in range(300)]
    assert identity([*noisy, finding("quiet", "pass")]).score == 2.5


def test_area_blends_scanner_and_answers():
    area = identity([finding("a", "pass")], [answered("no")])
    assert (area.automated_score, area.questionnaire_score, area.score) == (5, 0, 3)


def test_area_without_evidence_has_no_score():
    area = identity([finding(status="manual")], [answered("na"), answered("unanswered")])
    assert (area.score, area.level, area.confidence) == (None, NO_DATA, None)


def test_confidence_grows_with_evidence():
    checks = [finding(f"c{n}", "pass") for n in range(8)]
    answers = [answered("yes", f"q{n}") for n in range(2)]
    assert identity(checks[:1]).confidence is Confidence.LOW
    assert identity(checks).confidence is Confidence.MEDIUM
    assert identity(checks, answers).confidence is Confidence.HIGH


def test_failures_only_scanner_gives_a_low_confidence_floor():
    area = identity([finding(f"c{n}") for n in range(12)])
    assert (area.confidence, area.note) == (Confidence.LOW, FLOOR_NOTE)


def test_overall_is_weighted_and_ignores_areas_without_data():
    areas = scores([finding("a", "pass"), finding("b", "fail", area="cost_governance")])
    overall = score_overall(areas, WEIGHTS)
    # identity 5 at weight 1.5, cost 0 at weight 0.5
    assert (overall.score, overall.areas_with_data) == (3.8, 2)
    assert overall.confidence is Confidence.LOW
    assert score_overall(scores(), WEIGHTS).score is None


@pytest.mark.parametrize(
    ("statuses", "answer", "expected"),
    [
        ([], "unanswered", ControlStatus.NO_DATA),
        (["fail"], "no", ControlStatus.GAP),
        (["fail"], "yes", ControlStatus.PARTIAL),
        (["pass"], "unanswered", ControlStatus.NEEDS_EVIDENCE),
        ([], "yes", ControlStatus.NEEDS_EVIDENCE),
        (["pass"], "yes", ControlStatus.READY),
    ],
)
def test_control_status(statuses, answer, expected):
    control = {"areas": ["identity"], "keywords": ["mfa"], "questions": ["mfa"]}
    assert control_status(control, [finding(status=s) for s in statuses], [answered(answer)]) is (
        expected
    )


def test_control_matches_by_scanner_tag_or_by_keyword_inside_its_area():
    keyword = {"areas": ["identity"], "keywords": ["mfa"]}
    assert control_status(keyword, [finding(area="network")]) is ControlStatus.NO_DATA
    assert control_status(keyword, [finding("comfact")]) is ControlStatus.NO_DATA
    tagged = finding("other", area="network", control_tags=("CC6.1",))
    assert control_status({"tags": ["cc6.1"]}, [tagged]) is ControlStatus.GAP


def test_roadmap_items_link_back_to_controls():
    groups = group_findings([finding()])
    evidence = collect_evidence([pack(areas=["identity"], keywords=["mfa"])], groups, [])
    assert controls_by_item(evidence) == {"aws:root_mfa:identity": ("demo:c1",)}


def test_retention_takes_the_longest_period_and_keeps_the_location():
    plan = harmonize(select_packs("india_certin,india_dpdp"))
    assert plan.target_days == 365
    assert plan.driver.pack == "DPDP Act readiness"
    assert plan.locations == ("Within Indian jurisdiction",)
    assert [entry.days for entry in plan.entries] == [365, 365, 180]


def test_retention_tie_names_the_written_rule_before_the_assumption():
    plan = harmonize(select_packs("india_rbi,india_dpdp"))
    assert plan.driver.basis == "rule"
    assert plan.entries[-1].basis == "assumption"


def test_regional_view_sorts_deadlines_and_skips_packs_without_any():
    views = {
        view.region: (view.retention and view.retention.target_days, [c.hours for c in view.clocks])
        for view in regional_views(select_packs("all"))
    }
    assert views == {
        "Global": (365, []),
        "Australia": (None, [12, 72, 72, 72, 336, 720]),
        "EU": (None, [4, 24, 24, 72, 72, 720, 720]),
        "India": (730, [6, 6, 6, 24, 24, 72]),
        "Singapore": (365, [1, 2, 72, 336, 720]),
        "UK": (None, [72, 72]),
        "US": (2192, [24, 72, 720, 1440, 1440, 1440]),
    }
    assert list(views) == ["Global", "Australia", "EU", "India", "Singapore", "UK", "US"]
    assert regional_views(select_packs("soc2_ref")) == ()
    assert harmonize(select_packs("soc2_ref")) is None
