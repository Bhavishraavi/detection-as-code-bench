"""Command-line entry point for validating, compiling, replaying, and serving detections."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

import uvicorn

from dac_bench.compiler import RuleValidationError, load_and_compile_rules
from dac_bench.models import GateThresholds
from dac_bench.replay import run_replay_suite
from dac_bench.reporter import render_markdown_summary, write_reports


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dac-bench",
        description="Detection-as-Code CI/CD & Attack Replay Bench",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate Sigma YAML rules and ATT&CK tags")
    p_val.add_argument("--rules", type=Path, default=Path("rules"))

    p_comp = sub.add_parser("compile", help="Transpile Sigma rules to DuckDB SQL and Splunk SPL")
    p_comp.add_argument("--rules", type=Path, default=Path("rules"))
    p_comp.add_argument("--json", action="store_true", help="Output compiled rules as JSON")

    p_rep = sub.add_parser("replay", help="Replay labeled telemetry and enforce CI thresholds")
    p_rep.add_argument("--rules", type=Path, default=Path("rules"))
    p_rep.add_argument("--datasets", type=Path, default=Path("datasets"))
    p_rep.add_argument("--min-precision", type=float, default=0.90)
    p_rep.add_argument("--min-recall", type=float, default=0.90)
    p_rep.add_argument("--max-fpr", type=float, default=0.05)
    p_rep.add_argument("--output-dir", type=Path, default=None)

    p_srv = sub.add_parser("serve", help="Run the FastAPI backend and web dashboard")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate":
        try:
            compiled = load_and_compile_rules(args.rules)
        except (FileNotFoundError, RuleValidationError) as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1
        print(f"Validated {len(compiled)} Sigma rule(s) successfully.")
        for item in compiled:
            for warn in item.validation_warnings:
                print(f"  [WARN] {item.metadata.file_path}: {warn}")
        return 0

    if args.command == "compile":
        compiled = load_and_compile_rules(args.rules)
        if args.json:
            print(json.dumps([c.model_dump() for c in compiled], indent=2))
        else:
            for c in compiled:
                print(f"=== {c.metadata.title} ({c.table_name}) ===")
                print(f"DuckDB SQL: {c.duckdb_sql}")
                print(f"Splunk SPL: {c.splunk_spl}\n")
        return 0

    if args.command == "replay":
        thresholds = GateThresholds(
            min_precision=args.min_precision,
            min_recall=args.min_recall,
            max_fpr=args.max_fpr,
        )
        _, report = run_replay_suite(args.rules, args.datasets, thresholds)
        print(render_markdown_summary(report))
        if args.output_dir is not None:
            paths = write_reports(report, args.output_dir)
            print("Artifacts written:", ", ".join(f"{k}={v}" for k, v in paths.items()))
        return 0 if report.ci_passed else 2

    if args.command == "serve":
        uvicorn.run("dac_bench.api:app", host=args.host, port=args.port, reload=False)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
