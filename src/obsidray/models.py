"""Data models shared by the adapters, the engine and the report."""

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Platform(StrEnum):
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    OCI = "oci"
    ALIBABA = "alibaba"
    KUBERNETES = "kubernetes"
    M365 = "m365"
    GOOGLE_WORKSPACE = "google_workspace"
    IAC = "iac"
    AI = "ai"


class Area(StrEnum):
    IDENTITY = "identity"
    DATA = "data"
    NETWORK = "network"
    LOGGING = "logging"
    INCIDENT_RESPONSE = "incident_response"
    DEVSECOPS_IAC = "devsecops_iac"
    CONTAINERS = "containers"
    AI_WORKLOADS = "ai_workloads"
    COST_GOVERNANCE = "cost_governance"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Status(StrEnum):
    PASS = "pass"  # noqa: S105 - a check result, not a password
    FAIL = "fail"
    MANUAL = "manual"
    NOT_APPLICABLE_LICENSE = "not_applicable_license"


class Exposure(StrEnum):
    INTERNET = "internet"
    INTERNAL = "internal"
    UNKNOWN = "unknown"


class Environment(StrEnum):
    PROD = "prod"
    STAGING = "staging"
    DEV = "dev"
    UNKNOWN = "unknown"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Answer(StrEnum):
    YES = "yes"
    PARTIAL = "partial"
    NO = "no"
    NA = "na"
    UNANSWERED = "unanswered"


class ControlStatus(StrEnum):
    READY = "ready"
    PARTIAL = "partial"
    GAP = "gap"
    NEEDS_EVIDENCE = "needs_evidence"
    NO_DATA = "no_data"


class Strict(BaseModel):
    """Base for every model: unknown keys are errors, so typos in YAML surface."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class Finding(Strict):
    """One check result on one resource, in the same shape for every scanner."""

    id: str
    source: str
    platform: Platform
    account: str = ""
    region: str = ""
    resource_id: str = ""
    check_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = ""
    area: Area
    severity: Severity
    status: Status
    exposure: Exposure
    environment: Environment
    remediation: str = ""
    effort_hours: float = Field(gt=0, allow_inf_nan=False)
    control_tags: tuple[str, ...] = ()


class Question(Strict):
    id: str
    area: Area
    text: str
    action: str
    remediation: str
    severity: Severity
    effort_hours: float = Field(gt=0)


class AnsweredQuestion(Strict):
    question: Question
    answer: Answer


class AreaScore(Strict):
    area: Area
    label: str
    summary: str
    refs: tuple[str, ...]
    score: float | None
    level: str
    confidence: Confidence | None
    automated_score: float | None
    questionnaire_score: float | None
    pass_rate: float | None
    checks: int
    passed: int
    failed: int
    manual: int
    license_skipped: int
    answers: int
    note: str = ""


class OverallScore(Strict):
    score: float | None
    level: str
    confidence: Confidence | None
    areas_with_data: int


class PlatformScore(Strict):
    platform: Platform
    score: float | None
    areas: dict[Area, float | None]
    passed: int
    failed: int
    license_skipped: int


class ScoreBreakdown(Strict):
    severity_weight: float
    exposure_multiplier: float
    env_multiplier: float
    compliance_fanout: float
    area_gap_weight: float
    affected_multiplier: float
    effort_hours: float


class RoadmapItem(Strict):
    key: str
    rank: int
    kind: Literal["scanner", "process"]
    platform: str
    check_id: str
    area: Area
    title: str
    description: str
    severity: Severity
    exposure: Exposure
    environment: Environment
    effort_hours: float
    remediation: str
    affected_count: int
    sample_resources: tuple[str, ...]
    sources: tuple[str, ...]
    controls: tuple[str, ...]
    priority_score: float
    breakdown: ScoreBreakdown


class PackSource(Strict):
    title: str
    url: str = Field(pattern=r"^https://")


class RetentionRule(Strict):
    days: int = Field(gt=0)
    applies_to: str
    basis: Literal["rule", "assumption"]
    location: str = ""
    source_ref: str


class ReportingClock(Strict):
    name: str
    hours: int = Field(gt=0)
    trigger: str
    source_ref: str


class Control(Strict):
    """A readiness check: matched by scanner tag, by area plus keyword, or by answers."""

    id: str
    title: str
    summary: str
    areas: tuple[Area, ...] = ()
    keywords: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    questions: tuple[str, ...] = ()


class Pack(Strict):
    id: str
    name: str
    region: str
    version: str
    reviewed: str
    summary: str
    sources: tuple[PackSource, ...] = Field(min_length=1)
    retention: tuple[RetentionRule, ...] = ()
    clocks: tuple[ReportingClock, ...] = ()
    controls: tuple[Control, ...] = Field(min_length=1)


class ControlResult(Strict):
    id: str
    title: str
    summary: str
    status: ControlStatus
    checks_passing: int
    checks_failing: int
    answers: dict[str, Answer]
    roadmap_keys: tuple[str, ...]


class PackResult(Strict):
    id: str
    name: str
    region: str
    version: str
    reviewed: str
    summary: str
    sources: tuple[PackSource, ...]
    readiness: float | None
    assessed: int
    controls: tuple[ControlResult, ...]


class RetentionEntry(RetentionRule):
    pack: str


class RetentionPlan(Strict):
    """The one log retention setting that covers every selected pack of one region."""

    target_days: int
    driver: RetentionEntry
    locations: tuple[str, ...]
    entries: tuple[RetentionEntry, ...]


class ClockEntry(ReportingClock):
    pack: str


class RegionView(Strict):
    """Retention and reporting deadlines of the selected packs of one region."""

    region: str
    retention: RetentionPlan | None
    clocks: tuple[ClockEntry, ...]


class InputSummary(Strict):
    file: str
    adapter: str
    findings: int
    sha256: str


class Totals(Strict):
    findings: int
    passed: int
    failed: int
    manual: int
    license_skipped: int


class Report(Strict):
    schema_version: Literal["1.0"] = "1.0"
    tool_version: str
    org: str
    generated_at: str
    synthetic: bool
    disclaimer: str
    overall: OverallScore
    areas: tuple[AreaScore, ...]
    platforms: tuple[PlatformScore, ...]
    roadmap: tuple[RoadmapItem, ...]
    compliance: tuple[PackResult, ...]
    regions: tuple[RegionView, ...]
    answers: tuple[AnsweredQuestion, ...]
    inputs: tuple[InputSummary, ...]
    accounts: tuple[str, ...] = ()
    warnings: tuple[str, ...]
    totals: Totals
