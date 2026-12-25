"""Load and validate the YAML files: the bundled ones and the user's own."""

from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, TypeAdapter, ValidationError

from obsidray.models import (
    Area,
    Environment,
    Exposure,
    Pack,
    Platform,
    Question,
    Severity,
    Strict,
)

PACKAGE = files("obsidray")
GLOBAL_REGION = "Global"

MAX_YAML_BYTES = 1024 * 1024


class InputError(Exception):
    """A problem with a file or option that the user can fix."""


class AreaInfo(Strict):
    label: str
    summary: str
    refs: tuple[str, ...]
    effort_hours: float = Field(gt=0)


class AreaRule(Strict):
    area: Area
    words: tuple[str, ...]


class EffortRule(Strict):
    hours: float = Field(gt=0)
    words: tuple[str, ...]


class CheckMapping(Strict):
    areas: dict[Area, AreaInfo]
    platform_areas: dict[Platform, Area]
    service_areas: dict[Area, tuple[str, ...]]
    keyword_areas: tuple[AreaRule, ...]
    fallback_area: Area
    effort_rules: tuple[EffortRule, ...]
    internet_words: tuple[str, ...]
    environment_words: dict[Environment, tuple[str, ...]]


class Fanout(Strict):
    base: float
    per_control: float
    max: float


class AreaGap(Strict):
    base: float
    per_missing_level: float


class Affected(Strict):
    per_doubling: float = Field(ge=0)
    max: float = Field(ge=1)


class Blend(Strict):
    automated: float = Field(gt=0)
    questionnaire: float = Field(gt=0)


class ConfidenceLimits(Strict):
    high_signals: int
    medium_signals: int
    min_areas_overall: int


class Weights(Strict):
    levels: tuple[str, str, str, str, str, str]
    severity_weight: dict[Severity, float]
    exposure_multiplier: dict[Exposure, float]
    env_multiplier: dict[Environment, float]
    compliance_fanout: Fanout
    area_gap_weight: AreaGap
    affected_multiplier: Affected
    min_effort_hours: float = Field(gt=0)
    blend: Blend
    confidence: ConfidenceLimits
    area_weights: dict[Area, float]


class Overrides(Strict):
    """The user's own effort and area choices, by check ID."""

    effort_hours: dict[str, float] = {}
    areas: dict[str, Area] = {}


def reason_of(error: Exception) -> str:
    """Why data could not be read, without the values pydantic would quote from it."""
    if isinstance(error, ValidationError):
        problems = error.errors(include_input=False)
        return "; ".join(
            f"{'.'.join(map(str, p['loc']))}: {p['msg']}".removeprefix(": ") for p in problems
        )
    return str(error) if isinstance(error, ValueError) else f"{type(error).__name__}: {error}"


def parse_yaml(text: str, model: Any, name: str) -> Any:
    """Parse YAML text into `model`, with an error message that names the file."""
    try:
        return TypeAdapter(model).validate_python(yaml.safe_load(text))
    except ValidationError as error:
        raise InputError(f"{name} is not valid: {reason_of(error)}") from error
    except yaml.YAMLError as error:
        # The library's own message quotes the text, and these files can hold private text.
        raise InputError(f"{name} is not valid YAML: {type(error).__name__}") from error


def read_user_yaml(path: Path, model: Any) -> Any:
    try:
        if path.stat().st_size > MAX_YAML_BYTES:
            raise InputError(f"{path.name} is larger than {MAX_YAML_BYTES // 1024} KB")
        text = path.read_text(encoding="utf-8-sig")
        # Aliases let a few lines expand into gigabytes, and these files never need them.
        if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text)):
            raise InputError(f"{path.name} is not valid: YAML aliases are not allowed")
    except (OSError, UnicodeDecodeError) as error:
        raise InputError(f"Cannot read {path}: {error}") from error
    except (yaml.YAMLError, RecursionError) as error:
        raise InputError(f"{path.name} is not valid YAML: {type(error).__name__}") from error
    return parse_yaml(text, model, path.name)


def read_bundled(relative: str) -> str:
    return PACKAGE.joinpath(relative).read_text(encoding="utf-8")


def _bundled_yaml(relative: str, model: Any) -> Any:
    return parse_yaml(read_bundled(relative), model, relative)


def load_mapping() -> CheckMapping:
    return _bundled_yaml("data/check_mapping.yaml", CheckMapping)


def load_weights(path: Path | None = None) -> Weights:
    if path:
        return read_user_yaml(path, Weights)
    return _bundled_yaml("data/scoring_weights.yaml", Weights)


def load_questions() -> tuple[Question, ...]:
    return _bundled_yaml("data/questionnaire.yaml", tuple[Question, ...])


def load_packs() -> dict[str, Pack]:
    """Every bundled pack by ID, global ones first.

    Adding a YAML file to `packs/` is enough to add a pack, for any region.
    """
    names = [p.name for p in PACKAGE.joinpath("packs").iterdir() if p.name.endswith(".yaml")]
    packs = [_bundled_yaml(f"packs/{name}", Pack) for name in names]
    packs.sort(key=lambda pack: (pack.region != GLOBAL_REGION, pack.region, pack.id))
    return {pack.id: pack for pack in packs}


def select_packs(names: str) -> list[Pack]:
    """Turn `a,b`, `all` or `none` into packs."""
    packs = load_packs()
    if names == "all":
        return list(packs.values())
    wanted = [] if names == "none" else [name.strip() for name in names.split(",") if name.strip()]
    unknown = [name for name in wanted if name not in packs]
    if unknown:
        raise InputError(f"Unknown pack: {', '.join(unknown)}. Available: {', '.join(packs)}")
    return [packs[name] for name in dict.fromkeys(wanted)]
