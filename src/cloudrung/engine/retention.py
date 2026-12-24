"""Retention Clock Harmonizer: one log retention setting per region, plus reporting deadlines."""

from collections import defaultdict
from collections.abc import Iterable

from cloudrung.models import ClockEntry, Pack, RegionView, RetentionEntry, RetentionPlan


def regional_views(packs: Iterable[Pack]) -> tuple[RegionView, ...]:
    """One view per region whose selected packs set a retention period or a deadline."""
    by_region: dict[str, list[Pack]] = defaultdict(list)
    for pack in packs:
        if pack.retention or pack.clocks:
            by_region[pack.region].append(pack)
    return tuple(_region_view(region, members) for region, members in by_region.items())


def _region_view(region: str, packs: list[Pack]) -> RegionView:
    clocks = [ClockEntry(pack=p.name, **clock.model_dump()) for p in packs for clock in p.clocks]
    return RegionView(
        region=region,
        retention=harmonize(packs),
        clocks=tuple(sorted(clocks, key=lambda clock: clock.hours)),
    )


def harmonize(packs: Iterable[Pack]) -> RetentionPlan | None:
    """The longest period wins. On a tie, a written rule is named before an assumption."""
    entries = [
        RetentionEntry(pack=pack.name, **rule.model_dump())
        for pack in packs
        for rule in pack.retention
    ]
    if not entries:
        return None
    entries.sort(key=lambda entry: (-entry.days, entry.basis != "rule"))
    return RetentionPlan(
        target_days=entries[0].days,
        driver=entries[0],
        locations=tuple(dict.fromkeys(e.location for e in entries if e.location)),
        entries=tuple(entries),
    )
