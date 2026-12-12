"""FastAPI server exposing Sigma compilation, attack replay metrics, and live rule sandbox."""

from __future__ import annotations

import os
from pathlib import Path

import duckdb
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from dac_bench.compiler import RuleValidationError, load_and_compile_rules
from dac_bench.models import (
    CompiledRule,
    GateThresholds,
    SandboxTestRequest,
    SandboxTestResponse,
    SuiteReplayReport,
)
from dac_bench.replay import evaluate_inline_rule, run_replay_suite
from dac_bench.telemetry import load_all_datasets

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _rules_dir() -> Path:
    return Path(os.environ.get("DAC_RULES_DIR", str(PROJECT_ROOT / "rules")))


def _datasets_dir() -> Path:
    return Path(os.environ.get("DAC_DATASETS_DIR", str(PROJECT_ROOT / "datasets")))


def create_app(
    rules_dir: Path | None = None,
    datasets_dir: Path | None = None,
) -> FastAPI:
    """Build the FastAPI application with configurable rules and datasets directories."""
    app = FastAPI(
        title="Detection-as-Code CI/CD & Attack Replay Bench",
        version="0.1.0",
        description="Validate, transpile (DuckDB SQL & Splunk SPL), and replay Sigma rules against labeled telemetry.",
    )

    resolved_rules = rules_dir or _rules_dir()
    resolved_datasets = datasets_dir or _datasets_dir()

    @app.get("/", response_class=HTMLResponse)
    def serve_dashboard() -> HTMLResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=404, detail="Dashboard UI not found")
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "rules_dir": str(resolved_rules),
            "datasets_dir": str(resolved_datasets),
        }

    @app.get("/api/rules", response_model=list[CompiledRule])
    def list_rules() -> list[CompiledRule]:
        try:
            return load_and_compile_rules(resolved_rules)
        except (FileNotFoundError, RuleValidationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/report", response_model=SuiteReplayReport)
    def get_report(
        min_precision: float = Query(0.90, ge=0.0, le=1.0),
        min_recall: float = Query(0.90, ge=0.0, le=1.0),
        max_fpr: float = Query(0.05, ge=0.0, le=1.0),
    ) -> SuiteReplayReport:
        thresholds = GateThresholds(
            min_precision=min_precision,
            min_recall=min_recall,
            max_fpr=max_fpr,
        )
        try:
            _, report = run_replay_suite(resolved_rules, resolved_datasets, thresholds)
            return report
        except (FileNotFoundError, RuleValidationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/replay", response_model=SuiteReplayReport)
    def trigger_replay(thresholds: GateThresholds) -> SuiteReplayReport:
        try:
            _, report = run_replay_suite(resolved_rules, resolved_datasets, thresholds)
            return report
        except (FileNotFoundError, RuleValidationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/datasets")
    def get_datasets() -> dict[str, object]:
        try:
            datasets = load_all_datasets(resolved_datasets)
        except (FileNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        summary = {}
        for table_name, events in datasets.items():
            attack_count = sum(1 for e in events if e.label == "attack")
            benign_count = len(events) - attack_count
            summary[table_name] = {
                "total": len(events),
                "attack": attack_count,
                "benign": benign_count,
                "events": [e.model_dump() for e in events],
            }
        return summary

    @app.post("/api/sandbox/test", response_model=SandboxTestResponse)
    def test_sandbox_rule(req: SandboxTestRequest) -> SandboxTestResponse:
        try:
            return evaluate_inline_rule(
                yaml_content=req.yaml_content,
                datasets_dir=resolved_datasets,
                thresholds=req.thresholds,
                expected_rule_id=req.expected_rule_id,
            )
        except RuleValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except duckdb.Error as exc:
            raise HTTPException(
                status_code=422,
                detail=f"DuckDB execution error for generated query: {exc}",
            ) from exc

    return app


app = create_app()
