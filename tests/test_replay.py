"""Tests for attack replay scoring, quality gates, regression detection, and reports."""

from __future__ import annotations

from pathlib import Path

from dac_bench.models import GateThresholds
from dac_bench.replay import evaluate_inline_rule, run_replay_suite
from dac_bench.reporter import write_reports

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "rules"
DATASETS_DIR = REPO_ROOT / "datasets"


def test_full_replay_suite_passes_ci_gates() -> None:
    compiled, report = run_replay_suite(RULES_DIR, DATASETS_DIR, GateThresholds())
    assert len(compiled) == 10
    assert report.total_rules == 10
    assert report.passed_rules == 10
    assert report.failed_rules == 0
    assert report.total_events == 62
    assert report.ci_passed is True
    assert report.overall_precision == 1.0
    assert report.overall_recall == 1.0
    assert report.overall_fpr == 0.0
    assert len(report.attack_coverage) == 10


def test_regression_removing_exclusion_triggers_false_positive_gate() -> None:
    rule_path = RULES_DIR / "windows" / "proc_creation_encoded_powershell.yml"
    original_yaml = rule_path.read_text(encoding="utf-8")
    broken_yaml = original_yaml.replace(
        "condition: selection_img and selection_flags and not filter_vscode",
        "condition: selection_img and selection_flags",
    )

    resp = evaluate_inline_rule(
        yaml_content=broken_yaml,
        datasets_dir=DATASETS_DIR,
        thresholds=GateThresholds(min_precision=0.90, min_recall=0.90, max_fpr=0.05),
    )
    assert resp.replay.tp == 4
    assert resp.replay.fp == 1
    assert resp.replay.precision == 0.8
    assert resp.replay.passed is False
    assert any("Precision" in reason for reason in resp.replay.failure_reasons)


def test_regression_dropping_flag_misses_attack_and_fails_recall() -> None:
    rule_path = RULES_DIR / "windows" / "proc_creation_encoded_powershell.yml"
    original_yaml = rule_path.read_text(encoding="utf-8")
    narrowed_yaml = original_yaml.replace("      - ' -EncodedCommand '\n", "").replace(
        "      - ' -ec '\n", ""
    )

    resp = evaluate_inline_rule(
        yaml_content=narrowed_yaml,
        datasets_dir=DATASETS_DIR,
        thresholds=GateThresholds(min_precision=0.90, min_recall=0.90, max_fpr=0.05),
    )
    assert resp.replay.fn >= 2
    assert resp.replay.recall < 0.90
    assert resp.replay.passed is False
    assert any("Recall" in reason for reason in resp.replay.failure_reasons)


def test_write_reports_creates_json_markdown_and_html(tmp_path: Path) -> None:
    _, report = run_replay_suite(RULES_DIR, DATASETS_DIR)
    paths = write_reports(report, tmp_path)
    assert paths["json"].exists()
    assert paths["markdown"].exists()
    assert paths["html"].exists()
    assert "Detection-as-Code CI Report (PASS)" in paths["markdown"].read_text(encoding="utf-8")
    assert "CI GATE PASSED" in paths["html"].read_text(encoding="utf-8")
