"""Unit tests for Sigma rule validation, metadata extraction, and DuckDB/Splunk compilation."""

from __future__ import annotations

from pathlib import Path

import duckdb
import pytest

from dac_bench.compiler import (
    RuleValidationError,
    compile_rule_yaml,
    extract_attack_tags,
    load_and_compile_rules,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "rules"


def test_load_and_compile_all_repo_rules() -> None:
    compiled = load_and_compile_rules(RULES_DIR)
    assert len(compiled) == 10
    ids = {c.metadata.id for c in compiled}
    assert len(ids) == 10
    for item in compiled:
        assert item.duckdb_sql.startswith(f"SELECT * FROM {item.table_name} WHERE ")
        assert len(item.splunk_spl.strip()) > 0
        assert len(item.metadata.attack_techniques) >= 1


def test_extract_attack_tags() -> None:
    tactics, techniques = extract_attack_tags(
        ["attack.defense_evasion", "attack.t1562.001", "attack.t1562.001", "custom.tag"]
    )
    assert tactics == ["Defense Evasion"]
    assert techniques == ["T1562.001"]


def test_validation_rejects_missing_id_and_technique() -> None:
    bad_yaml = """
title: Incomplete Rule
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\cmd.exe'
  condition: selection
level: high
"""
    with pytest.raises(RuleValidationError, match="missing a mandatory UUID"):
        compile_rule_yaml(bad_yaml)


def test_validation_rejects_unsupported_logsource() -> None:
    bad_yaml = """
title: Unsupported Logsource
id: 00000000-0000-0000-0000-000000000099
logsource:
  product: zeek
  service: dns
detection:
  selection:
    query|endswith: '.evil.example'
  condition: selection
level: medium
tags:
  - attack.command_and_control
  - attack.t1071.004
"""
    with pytest.raises(RuleValidationError, match="Unsupported logsource"):
        compile_rule_yaml(bad_yaml)


def test_duplicate_rule_ids_fail_compilation(tmp_path: Path) -> None:
    rule_yaml = """
title: Duplicate Rule
id: 11111111-1111-1111-1111-111111111199
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\whoami.exe'
  condition: selection
level: low
tags:
  - attack.discovery
  - attack.t1033
"""
    (tmp_path / "a.yml").write_text(rule_yaml, encoding="utf-8")
    (tmp_path / "b.yml").write_text(rule_yaml, encoding="utf-8")
    with pytest.raises(RuleValidationError, match="Duplicate rule ID"):
        load_and_compile_rules(tmp_path)


def test_duckdb_backend_handles_quotes_wildcards_cased_and_null_not() -> None:
    yaml_str = r"""
title: Edge Case Rule
id: 22222222-2222-2222-2222-222222222299
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\cmd.exe'
    CommandLine|contains|cased: 'echo ''Literal\*Marker'''
  filter_parent:
    ParentImage|endswith: '\explorer.exe'
  condition: selection and not filter_parent
level: medium
tags:
  - attack.execution
  - attack.t1059.003
"""
    compiled = compile_rule_yaml(yaml_str)
    assert any("Splunk SPL" in w for w in compiled.validation_warnings)
    assert compiled.splunk_spl.startswith("# Splunk SPL unavailable")

    con = duckdb.connect(":memory:")
    con.execute(
        'CREATE TABLE sysmon_events (EventID INT, Image VARCHAR, CommandLine VARCHAR, ParentImage VARCHAR)'
    )
    con.executemany(
        "INSERT INTO sysmon_events VALUES (?, ?, ?, ?)",
        [
            # Exact cased + single quote + literal asterisk + NULL ParentImage (should match!)
            (1, r"C:\Windows\System32\cmd.exe", "cmd /c echo 'Literal*Marker'", None),
            # Wrong case for |cased (should NOT match)
            (1, r"C:\Windows\System32\cmd.exe", "cmd /c echo 'literal*marker'", None),
            # Escaped asterisk check: should NOT match arbitrary text between Literal and Marker
            (1, r"C:\Windows\System32\cmd.exe", "cmd /c echo 'LiteralXYZMarker'", None),
            # Excluded ParentImage (should NOT match)
            (1, r"C:\Windows\System32\cmd.exe", "cmd /c echo 'Literal*Marker'", r"C:\Windows\explorer.exe"),
        ],
    )
    rows = con.execute(compiled.duckdb_sql).fetchall()
    con.close()
    assert len(rows) == 1
    assert rows[0][2] == "cmd /c echo 'Literal*Marker'"
