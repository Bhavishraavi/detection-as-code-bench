"""Integration tests for the FastAPI dashboard and replay endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from dac_bench.api import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
client = TestClient(create_app(REPO_ROOT / "rules", REPO_ROOT / "datasets"))


def test_dashboard_and_health_endpoints() -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert "Detection-as-Code" in home.text

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"


def test_rules_report_and_datasets_endpoints() -> None:
    rules = client.get("/api/rules")
    assert rules.status_code == 200
    assert len(rules.json()) == 10

    report = client.get("/api/report")
    assert report.status_code == 200
    data = report.json()
    assert data["ci_passed"] is True
    assert data["passed_rules"] == 10

    datasets = client.get("/api/datasets")
    assert datasets.status_code == 200
    ds = datasets.json()
    assert ds["sysmon_events"]["total"] == 40
    assert ds["powershell_events"]["total"] == 8
    assert ds["cloudtrail_events"]["total"] == 14


def test_sandbox_endpoint_valid_and_invalid_inputs() -> None:
    rule_yaml = (
        REPO_ROOT / "rules" / "windows" / "proc_creation_certutil_download.yml"
    ).read_text(encoding="utf-8")
    ok_resp = client.post("/api/sandbox/test", json={"yaml_content": rule_yaml})
    assert ok_resp.status_code == 200
    payload = ok_resp.json()
    assert payload["replay"]["tp"] == 3
    assert payload["replay"]["fp"] == 0
    assert payload["replay"]["passed"] is True

    bad_resp = client.post("/api/sandbox/test", json={"yaml_content": "title: [broken"})
    assert bad_resp.status_code == 422

    bad_col_resp = client.post(
        "/api/sandbox/test",
        json={
            "yaml_content": """
title: Missing Column Test
id: 99999999-9999-9999-9999-999999999999
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    NonExistentField: 'foo'
  condition: selection
level: low
tags:
  - attack.execution
  - attack.t1059
"""
        },
    )
    assert bad_col_resp.status_code == 422
    assert "DuckDB" in bad_col_resp.json()["detail"]
