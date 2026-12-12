"""Pydantic data models for rule compilation, attack replay, and coverage reporting."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class RuleMetadata(BaseModel):
    """Structured metadata extracted from a Sigma rule YAML definition."""

    id: str
    title: str
    status: str = "experimental"
    level: str = "medium"
    description: str = ""
    author: str = ""
    date: str = ""
    logsource: dict[str, str] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    attack_tactics: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    falsepositives: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    file_path: str = ""


class CompiledRule(BaseModel):
    """Validated Sigma rule paired with transpiled DuckDB SQL and Splunk SPL."""

    metadata: RuleMetadata
    table_name: str
    duckdb_sql: str
    splunk_spl: str
    raw_yaml: str
    validation_warnings: list[str] = Field(default_factory=list)


class TelemetryEvent(BaseModel):
    """Normalized labeled telemetry record loaded from a replay dataset."""

    event_id: str
    timestamp: str
    source_table: str
    label: Literal["attack", "benign"]
    expected_rule_ids: list[str] = Field(default_factory=list)
    scenario: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)


class MatchedEventSample(BaseModel):
    """Sample event surfaced in replay output for TP/FP/FN inspection."""

    event_id: str
    timestamp: str
    label: Literal["attack", "benign"]
    scenario: str
    expected_rule_ids: list[str] = Field(default_factory=list)
    classification: Literal["TP", "FP", "FN"]
    summary: str
    payload: dict[str, Any] = Field(default_factory=dict)


class GateThresholds(BaseModel):
    """CI/CD quality gate thresholds enforced per rule and suite."""

    min_precision: float = 0.90
    min_recall: float = 0.90
    max_fpr: float = 0.05


class RuleReplayResult(BaseModel):
    """Evaluation metrics and matched/missed evidence for a single compiled rule."""

    rule_id: str
    title: str
    level: str
    table_name: str
    attack_tactics: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    duckdb_sql: str
    splunk_spl: str
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    fpr: float
    passed: bool
    failure_reasons: list[str] = Field(default_factory=list)
    matched_samples: list[MatchedEventSample] = Field(default_factory=list)
    missed_samples: list[MatchedEventSample] = Field(default_factory=list)


class TechniqueCoverage(BaseModel):
    """MITRE ATT&CK coverage summary per technique and tactic."""

    technique_id: str
    tactic: str
    rule_count: int
    passed_rules: int
    avg_f1: float
    rule_ids: list[str] = Field(default_factory=list)


class SuiteReplayReport(BaseModel):
    """Aggregate replay and quality-gate report across the entire rule suite."""

    generated_at: str
    total_rules: int
    passed_rules: int
    failed_rules: int
    total_events: int
    overall_precision: float
    overall_recall: float
    overall_f1: float
    overall_fpr: float
    ci_passed: bool
    thresholds: GateThresholds
    rule_results: list[RuleReplayResult] = Field(default_factory=list)
    attack_coverage: list[TechniqueCoverage] = Field(default_factory=list)


class SandboxTestRequest(BaseModel):
    """Request body for live Sigma YAML compilation & replay in the Web UI."""

    yaml_content: str
    expected_rule_id: str | None = None
    thresholds: GateThresholds = Field(default_factory=GateThresholds)


class SandboxTestResponse(BaseModel):
    """Result of compiling and replaying a custom/edited Sigma rule YAML."""

    compiled: CompiledRule
    replay: RuleReplayResult
