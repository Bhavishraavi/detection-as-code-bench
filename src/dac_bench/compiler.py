"""Sigma rule loading, metadata validation, and multi-target transpilation."""

from __future__ import annotations

from pathlib import Path
import re

from sigma.backends.splunk import SplunkBackend
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
import yaml

from dac_bench.duck_backend import (
    TABLE_CLOUDTRAIL,
    TABLE_POWERSHELL,
    TABLE_SYSMON,
    DuckDBBackend,
    duckdb_logsource_pipeline,
    splunk_telemetry_pipeline,
)
from dac_bench.models import CompiledRule, RuleMetadata

VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)

TACTIC_MAP = {
    "reconnaissance": "Reconnaissance",
    "resource_development": "Resource Development",
    "initial_access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access",
    "discovery": "Discovery",
    "lateral_movement": "Lateral Movement",
    "collection": "Collection",
    "command_and_control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


class RuleValidationError(ValueError):
    """Raised when a Sigma rule fails schema, metadata, or compilation validation."""


def extract_attack_tags(tags: list[str]) -> tuple[list[str], list[str]]:
    """Split Sigma ATT&CK tags into human-readable tactics and technique IDs."""
    tactics: list[str] = []
    techniques: list[str] = []
    for tag in tags:
        lower = tag.strip().lower()
        tech_match = TECHNIQUE_RE.match(lower)
        if tech_match:
            tech = tech_match.group(1).upper()
            if tech not in techniques:
                techniques.append(tech)
            continue
        if lower.startswith("attack."):
            slug = lower.split(".", 1)[1]
            tactic = TACTIC_MAP.get(slug)
            if tactic and tactic not in tactics:
                tactics.append(tactic)
    return tactics, techniques


def resolve_table_for_logsource(logsource: dict[str, str]) -> str:
    """Resolve the normalized DuckDB table name from a Sigma logsource block."""
    product = (logsource.get("product") or "").lower()
    category = (logsource.get("category") or "").lower()
    service = (logsource.get("service") or "").lower()

    if product == "windows" and category == "process_creation":
        return TABLE_SYSMON
    if product == "windows" and category == "ps_script":
        return TABLE_POWERSHELL
    if product == "aws" and service == "cloudtrail":
        return TABLE_CLOUDTRAIL
    raise RuleValidationError(
        f"Unsupported logsource for bench: product={product!r}, category={category!r}, service={service!r}"
    )


def validate_sigma_metadata(rule: SigmaRule, raw_doc: dict, source: str) -> list[str]:
    """Validate mandatory detection-as-code fields and collect non-fatal warnings."""
    errors: list[str] = []
    warnings: list[str] = []

    if not rule.id:
        errors.append("Rule is missing a mandatory UUID 'id'.")
    if not rule.title or not rule.title.strip():
        errors.append("Rule is missing a non-empty 'title'.")
    level = str(rule.level.name).lower() if rule.level else ""
    if level not in VALID_LEVELS:
        errors.append(f"Rule level {level!r} must be one of {sorted(VALID_LEVELS)}.")

    logsource_dict = {
        k: str(v)
        for k, v in (raw_doc.get("logsource") or {}).items()
        if v is not None
    }
    try:
        resolve_table_for_logsource(logsource_dict)
    except RuleValidationError as exc:
        errors.append(str(exc))

    tags = [str(t) for t in (raw_doc.get("tags") or [])]
    tactics, techniques = extract_attack_tags(tags)
    if not techniques:
        errors.append("Rule must include at least one MITRE ATT&CK technique tag (e.g. 'attack.t1059.001').")
    if not tactics:
        warnings.append("No MITRE ATT&CK tactic tag found (e.g. 'attack.execution').")
    if not rule.description:
        warnings.append("Missing rule description.")
    if not rule.falsepositives:
        warnings.append("Missing 'falsepositives' documentation.")

    if errors:
        joined = "; ".join(errors)
        raise RuleValidationError(f"{source}: {joined}")
    return warnings


def compile_rule_yaml(yaml_content: str, file_path: str = "<inline>") -> CompiledRule:
    """Parse, validate, and transpile a single Sigma YAML rule to DuckDB SQL and Splunk SPL."""
    try:
        raw_doc = yaml.safe_load(yaml_content)
    except yaml.YAMLError as exc:
        raise RuleValidationError(f"{file_path}: Invalid YAML syntax: {exc}") from exc

    if not isinstance(raw_doc, dict):
        raise RuleValidationError(f"{file_path}: Sigma rule YAML must parse to a mapping.")

    try:
        rule = SigmaRule.from_yaml(yaml_content)
    except SigmaError as exc:
        raise RuleValidationError(f"{file_path}: Sigma parse error: {exc}") from exc

    warnings = validate_sigma_metadata(rule, raw_doc, file_path)

    logsource_dict = {
        k: str(v)
        for k, v in (raw_doc.get("logsource") or {}).items()
        if v is not None
    }
    table_name = resolve_table_for_logsource(logsource_dict)
    tags = [str(t) for t in (raw_doc.get("tags") or [])]
    tactics, techniques = extract_attack_tags(tags)

    duck_backend = DuckDBBackend(
        processing_pipeline=duckdb_logsource_pipeline(),
        default_table=table_name,
    )
    splunk_backend = SplunkBackend(processing_pipeline=splunk_telemetry_pipeline())

    try:
        duck_queries = duck_backend.convert_rule(rule)
    except (SigmaError, NotImplementedError) as exc:
        raise RuleValidationError(f"{file_path}: DuckDB transpilation failed: {exc}") from exc

    if not duck_queries:
        raise RuleValidationError(f"{file_path}: Rule produced empty DuckDB query output.")

    try:
        splunk_queries = splunk_backend.convert_rule(rule)
    except (SigmaError, NotImplementedError) as exc:
        warnings.append(f"Splunk SPL transpilation fallback: {exc}")
        splunk_queries = [f"# Splunk SPL unavailable for rule modifiers: {exc}"]

    duck_sql = (
        " UNION ALL ".join(duck_queries) if len(duck_queries) > 1 else duck_queries[0]
    )
    if len(splunk_queries) > 1:
        appends = " ".join(f"| append [search {q}]" for q in splunk_queries[1:])
        splunk_spl = f"{splunk_queries[0]} {appends}"
    else:
        splunk_spl = splunk_queries[0]

    metadata = RuleMetadata(
        id=str(rule.id),
        title=rule.title,
        status=str(rule.status.name).lower() if rule.status else "experimental",
        level=str(rule.level.name).lower() if rule.level else "medium",
        description=rule.description or "",
        author=rule.author or "",
        date=str(rule.date) if rule.date else "",
        logsource=logsource_dict,
        tags=tags,
        attack_tactics=tactics,
        attack_techniques=techniques,
        falsepositives=[str(fp) for fp in (rule.falsepositives or [])],
        references=[str(ref) for ref in (rule.references or [])],
        file_path=file_path,
    )

    return CompiledRule(
        metadata=metadata,
        table_name=table_name,
        duckdb_sql=duck_sql,
        splunk_spl=splunk_spl,
        raw_yaml=yaml_content,
        validation_warnings=warnings,
    )


def load_and_compile_rules(rules_dir: Path) -> list[CompiledRule]:
    """Load, validate, and compile all Sigma YAML rules under a directory."""
    if not rules_dir.exists():
        raise FileNotFoundError(f"Rules directory not found: {rules_dir}")

    rule_files = sorted(
        p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    if not rule_files:
        raise RuleValidationError(f"No Sigma YAML rule files found in {rules_dir}")

    compiled_rules: list[CompiledRule] = []
    seen_ids: dict[str, str] = {}
    for path in rule_files:
        rel_path = str(path.relative_to(rules_dir)).replace("\\", "/")
        compiled = compile_rule_yaml(path.read_text(encoding="utf-8"), file_path=rel_path)
        rule_id = compiled.metadata.id
        if rule_id in seen_ids:
            raise RuleValidationError(
                f"Duplicate rule ID {rule_id} in {rel_path} and {seen_ids[rule_id]}"
            )
        seen_ids[rule_id] = rel_path
        compiled_rules.append(compiled)

    return compiled_rules
