"""Attack replay runner, confusion-matrix evaluation, and ATT&CK coverage aggregation."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import duckdb

from dac_bench.compiler import compile_rule_yaml, load_and_compile_rules
from dac_bench.models import (
    CompiledRule,
    GateThresholds,
    MatchedEventSample,
    RuleReplayResult,
    SandboxTestResponse,
    SuiteReplayReport,
    TechniqueCoverage,
    TelemetryEvent,
)
from dac_bench.telemetry import create_telemetry_db, load_all_datasets


def _summarize_event(event: TelemetryEvent) -> str:
    """Produce a concise one-line summary for UI and CLI inspection."""
    payload = event.payload
    if "CommandLine" in payload or "Image" in payload:
        image = payload.get("Image") or "<unknown>"
        cmd = payload.get("CommandLine") or "<null>"
        return f"{image} :: {cmd}"
    if "ScriptBlockText" in payload:
        snippet = str(payload.get("ScriptBlockText") or "").replace("\n", " ")
        return snippet[:140] + ("..." if len(snippet) > 140 else "")
    if "eventName" in payload:
        src = payload.get("eventSource") or ""
        name = payload.get("eventName") or ""
        actor = payload.get("userIdentity.arn") or ""
        return f"{src}:{name} ({actor})"
    return event.scenario


def _compute_metrics(tp: int, fp: int, tn: int, fn: int) -> tuple[float, float, float, float]:
    """Compute precision, recall, F1, and false-positive rate with safe zero guards."""
    if (tp + fp) > 0:
        precision = tp / (tp + fp)
    else:
        precision = 1.0 if fn == 0 else 0.0

    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    f1 = (
        (2 * precision * recall) / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    return (
        round(precision, 4),
        round(recall, 4),
        round(f1, 4),
        round(fpr, 4),
    )


def evaluate_compiled_rule(
    con: duckdb.DuckDBPyConnection,
    compiled: CompiledRule,
    table_events: list[TelemetryEvent],
    thresholds: GateThresholds,
    target_rule_id: str | None = None,
) -> RuleReplayResult:
    """Execute a compiled DuckDB rule query and score against expected telemetry labels."""
    cursor = con.execute(compiled.duckdb_sql)
    col_names = [desc[0] for desc in (cursor.description or [])]
    event_id_idx = col_names.index("event_id")
    matched_ids = {str(row[event_id_idx]) for row in cursor.fetchall()}

    eval_rule_id = target_rule_id or compiled.metadata.id

    tp = fp = tn = fn = 0
    matched_samples: list[MatchedEventSample] = []
    missed_samples: list[MatchedEventSample] = []

    for event in table_events:
        is_expected = eval_rule_id in event.expected_rule_ids
        is_matched = event.event_id in matched_ids

        if is_matched and is_expected:
            tp += 1
            matched_samples.append(
                MatchedEventSample(
                    event_id=event.event_id,
                    timestamp=event.timestamp,
                    label=event.label,
                    scenario=event.scenario,
                    expected_rule_ids=event.expected_rule_ids,
                    classification="TP",
                    summary=_summarize_event(event),
                    payload=event.payload,
                )
            )
        elif is_matched and not is_expected:
            fp += 1
            matched_samples.append(
                MatchedEventSample(
                    event_id=event.event_id,
                    timestamp=event.timestamp,
                    label=event.label,
                    scenario=event.scenario,
                    expected_rule_ids=event.expected_rule_ids,
                    classification="FP",
                    summary=_summarize_event(event),
                    payload=event.payload,
                )
            )
        elif not is_matched and is_expected:
            fn += 1
            missed_samples.append(
                MatchedEventSample(
                    event_id=event.event_id,
                    timestamp=event.timestamp,
                    label=event.label,
                    scenario=event.scenario,
                    expected_rule_ids=event.expected_rule_ids,
                    classification="FN",
                    summary=_summarize_event(event),
                    payload=event.payload,
                )
            )
        else:
            tn += 1

    precision, recall, f1, fpr = _compute_metrics(tp, fp, tn, fn)
    failures: list[str] = []
    if precision < thresholds.min_precision:
        failures.append(
            f"Precision {precision:.3f} below threshold {thresholds.min_precision:.3f}"
        )
    if recall < thresholds.min_recall:
        failures.append(
            f"Recall {recall:.3f} below threshold {thresholds.min_recall:.3f}"
        )
    if fpr > thresholds.max_fpr:
        failures.append(
            f"False-positive rate {fpr:.3f} exceeds threshold {thresholds.max_fpr:.3f}"
        )

    return RuleReplayResult(
        rule_id=compiled.metadata.id,
        title=compiled.metadata.title,
        level=compiled.metadata.level,
        table_name=compiled.table_name,
        attack_tactics=compiled.metadata.attack_tactics,
        attack_techniques=compiled.metadata.attack_techniques,
        duckdb_sql=compiled.duckdb_sql,
        splunk_spl=compiled.splunk_spl,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        fpr=fpr,
        passed=len(failures) == 0,
        failure_reasons=failures,
        matched_samples=matched_samples,
        missed_samples=missed_samples,
    )


def _aggregate_attack_coverage(
    results: list[RuleReplayResult],
) -> list[TechniqueCoverage]:
    """Build per-technique MITRE ATT&CK coverage summaries."""
    grouped: dict[tuple[str, str], list[RuleReplayResult]] = defaultdict(list)
    for res in results:
        tactic = res.attack_tactics[0] if res.attack_tactics else "Uncategorized"
        for tech in res.attack_techniques:
            grouped[(tech, tactic)].append(res)

    coverage: list[TechniqueCoverage] = []
    for (tech_id, tactic), items in sorted(grouped.items()):
        avg_f1 = round(sum(item.f1 for item in items) / len(items), 4)
        coverage.append(
            TechniqueCoverage(
                technique_id=tech_id,
                tactic=tactic,
                rule_count=len(items),
                passed_rules=sum(1 for item in items if item.passed),
                avg_f1=avg_f1,
                rule_ids=[item.rule_id for item in items],
            )
        )
    return coverage


def run_replay_suite(
    rules_dir: Path,
    datasets_dir: Path,
    thresholds: GateThresholds | None = None,
) -> tuple[list[CompiledRule], SuiteReplayReport]:
    """Compile all Sigma rules, load telemetry into DuckDB, and score the full suite."""
    active_thresholds = thresholds or GateThresholds()
    compiled_rules = load_and_compile_rules(rules_dir)
    datasets = load_all_datasets(datasets_dir)
    con = create_telemetry_db(datasets)

    try:
        rule_results = [
            evaluate_compiled_rule(
                con=con,
                compiled=compiled,
                table_events=datasets.get(compiled.table_name, []),
                thresholds=active_thresholds,
            )
            for compiled in compiled_rules
        ]
    finally:
        con.close()

    total_tp = sum(r.tp for r in rule_results)
    total_fp = sum(r.fp for r in rule_results)
    total_tn = sum(r.tn for r in rule_results)
    total_fn = sum(r.fn for r in rule_results)
    overall_prec, overall_rec, overall_f1, overall_fpr = _compute_metrics(
        total_tp, total_fp, total_tn, total_fn
    )

    passed_count = sum(1 for r in rule_results if r.passed)
    failed_count = len(rule_results) - passed_count

    report = SuiteReplayReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        total_rules=len(rule_results),
        passed_rules=passed_count,
        failed_rules=failed_count,
        total_events=sum(len(ev) for ev in datasets.values()),
        overall_precision=overall_prec,
        overall_recall=overall_rec,
        overall_f1=overall_f1,
        overall_fpr=overall_fpr,
        ci_passed=failed_count == 0,
        thresholds=active_thresholds,
        rule_results=rule_results,
        attack_coverage=_aggregate_attack_coverage(rule_results),
    )
    return compiled_rules, report


def evaluate_inline_rule(
    yaml_content: str,
    datasets_dir: Path,
    thresholds: GateThresholds | None = None,
    expected_rule_id: str | None = None,
) -> SandboxTestResponse:
    """Compile and replay a single inline Sigma YAML rule for interactive tuning."""
    active_thresholds = thresholds or GateThresholds()
    compiled = compile_rule_yaml(yaml_content, file_path="<sandbox>")
    datasets = load_all_datasets(datasets_dir)
    con = create_telemetry_db(datasets)
    try:
        replay = evaluate_compiled_rule(
            con=con,
            compiled=compiled,
            table_events=datasets.get(compiled.table_name, []),
            thresholds=active_thresholds,
            target_rule_id=expected_rule_id or compiled.metadata.id,
        )
    finally:
        con.close()
    return SandboxTestResponse(compiled=compiled, replay=replay)
