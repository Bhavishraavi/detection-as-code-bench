"""Telemetry dataset loader and DuckDB schema manager."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import duckdb

from dac_bench.duck_backend import (
    TABLE_CLOUDTRAIL,
    TABLE_POWERSHELL,
    TABLE_SYSMON,
)
from dac_bench.models import TelemetryEvent

TABLE_SCHEMAS: dict[str, list[tuple[str, str]]] = {
    TABLE_SYSMON: [
        ("event_id", "VARCHAR"),
        ("timestamp", "VARCHAR"),
        ("label", "VARCHAR"),
        ("expected_rule_ids", "VARCHAR[]"),
        ("scenario", "VARCHAR"),
        ("EventID", "INTEGER"),
        ("Image", "VARCHAR"),
        ("OriginalFileName", "VARCHAR"),
        ("CommandLine", "VARCHAR"),
        ("ParentImage", "VARCHAR"),
        ("ParentCommandLine", "VARCHAR"),
        ("CurrentDirectory", "VARCHAR"),
        ("Company", "VARCHAR"),
        ("Product", "VARCHAR"),
        ("User", "VARCHAR"),
        ("IntegrityLevel", "VARCHAR"),
        ("Hashes", "VARCHAR"),
    ],
    TABLE_POWERSHELL: [
        ("event_id", "VARCHAR"),
        ("timestamp", "VARCHAR"),
        ("label", "VARCHAR"),
        ("expected_rule_ids", "VARCHAR[]"),
        ("scenario", "VARCHAR"),
        ("EventID", "INTEGER"),
        ("ScriptBlockText", "VARCHAR"),
        ("Path", "VARCHAR"),
        ("User", "VARCHAR"),
    ],
    TABLE_CLOUDTRAIL: [
        ("event_id", "VARCHAR"),
        ("timestamp", "VARCHAR"),
        ("label", "VARCHAR"),
        ("expected_rule_ids", "VARCHAR[]"),
        ("scenario", "VARCHAR"),
        ("eventSource", "VARCHAR"),
        ("eventName", "VARCHAR"),
        ("awsRegion", "VARCHAR"),
        ("sourceIPAddress", "VARCHAR"),
        ("userAgent", "VARCHAR"),
        ("userIdentity.type", "VARCHAR"),
        ("userIdentity.arn", "VARCHAR"),
        ("requestParameters.policyArn", "VARCHAR"),
        ("requestParameters.x-amz-acl", "VARCHAR"),
        ("requestParameters.bucketPolicy", "VARCHAR"),
        ("requestParameters.bucketName", "VARCHAR"),
        ("errorCode", "VARCHAR"),
        ("errorMessage", "VARCHAR"),
    ],
}

DATASET_FILES: dict[str, str] = {
    TABLE_SYSMON: "sysmon_events.jsonl",
    TABLE_POWERSHELL: "powershell_events.jsonl",
    TABLE_CLOUDTRAIL: "cloudtrail_events.jsonl",
}

METADATA_FIELDS = {"event_id", "timestamp", "label", "expected_rule_ids", "scenario"}


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def load_jsonl_events(file_path: Path, source_table: str) -> list[TelemetryEvent]:
    """Read and validate labeled JSONL telemetry events for one log table."""
    if not file_path.exists():
        raise FileNotFoundError(f"Telemetry dataset not found: {file_path}")

    events: list[TelemetryEvent] = []
    for line_no, raw_line in enumerate(
        file_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{file_path}:{line_no}: invalid JSON: {exc}") from exc

        payload = {k: v for k, v in row.items() if k not in METADATA_FIELDS}
        events.append(
            TelemetryEvent(
                event_id=str(row["event_id"]),
                timestamp=str(row["timestamp"]),
                source_table=source_table,
                label=row["label"],
                expected_rule_ids=[str(r) for r in row.get("expected_rule_ids", [])],
                scenario=str(row.get("scenario", "")),
                payload=payload,
            )
        )
    return events


def load_all_datasets(datasets_dir: Path) -> dict[str, list[TelemetryEvent]]:
    """Load all supported telemetry tables from datasets_dir."""
    return {
        table_name: load_jsonl_events(datasets_dir / filename, table_name)
        for table_name, filename in DATASET_FILES.items()
    }


def create_telemetry_db(
    datasets: dict[str, list[TelemetryEvent]],
) -> duckdb.DuckDBPyConnection:
    """Create an in-memory DuckDB database populated with normalized telemetry tables."""
    con = duckdb.connect(":memory:")
    for table_name, schema in TABLE_SCHEMAS.items():
        cols_sql = ", ".join(
            f"{_quote_ident(col_name)} {col_type}" for col_name, col_type in schema
        )
        con.execute(f"CREATE TABLE {table_name} ({cols_sql})")

        events = datasets.get(table_name, [])
        if not events:
            continue

        col_names = [col_name for col_name, _ in schema]
        placeholders = ", ".join("?" for _ in col_names)
        insert_cols = ", ".join(_quote_ident(col_name) for col_name in col_names)
        insert_sql = f"INSERT INTO {table_name} ({insert_cols}) VALUES ({placeholders})"

        rows: list[list[Any]] = []
        for event in events:
            merged: dict[str, Any] = {
                "event_id": event.event_id,
                "timestamp": event.timestamp,
                "label": event.label,
                "expected_rule_ids": event.expected_rule_ids,
                "scenario": event.scenario,
                **event.payload,
            }
            rows.append([merged.get(col) for col in col_names])
        con.executemany(insert_sql, rows)

    return con
