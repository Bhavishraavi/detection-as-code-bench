"""Custom pySigma DuckDB SQL backend and logsource pipelines."""

from __future__ import annotations

from typing import Any, ClassVar

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.state import ConversionState
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    SetStateTransformation,
)
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCompareExpression,
    SigmaRegularExpression,
    SigmaString,
)

TABLE_SYSMON = "sysmon_events"
TABLE_POWERSHELL = "powershell_events"
TABLE_CLOUDTRAIL = "cloudtrail_events"


def duckdb_logsource_pipeline() -> ProcessingPipeline:
    """Route Sigma logsources to DuckDB tables and inject EventID guards."""
    return ProcessingPipeline(
        name="duckdb-telemetry-pipeline",
        priority=20,
        items=[
            ProcessingItem(
                identifier="duckdb_windows_process_creation",
                transformation=SetStateTransformation("table", TABLE_SYSMON),
                rule_conditions=[
                    LogsourceCondition(category="process_creation", product="windows")
                ],
            ),
            ProcessingItem(
                identifier="duckdb_windows_process_creation_eventid",
                transformation=AddConditionTransformation({"EventID": 1}),
                rule_conditions=[
                    LogsourceCondition(category="process_creation", product="windows")
                ],
            ),
            ProcessingItem(
                identifier="duckdb_windows_ps_script",
                transformation=SetStateTransformation("table", TABLE_POWERSHELL),
                rule_conditions=[
                    LogsourceCondition(category="ps_script", product="windows")
                ],
            ),
            ProcessingItem(
                identifier="duckdb_windows_ps_script_eventid",
                transformation=AddConditionTransformation({"EventID": 4104}),
                rule_conditions=[
                    LogsourceCondition(category="ps_script", product="windows")
                ],
            ),
            ProcessingItem(
                identifier="duckdb_aws_cloudtrail",
                transformation=SetStateTransformation("table", TABLE_CLOUDTRAIL),
                rule_conditions=[
                    LogsourceCondition(product="aws", service="cloudtrail")
                ],
            ),
        ],
    )


def splunk_telemetry_pipeline() -> ProcessingPipeline:
    """Extend pySigma's sysmon pipeline with PowerShell and CloudTrail metadata."""
    base = sysmon_pipeline()
    extra = ProcessingPipeline(
        name="splunk-telemetry-extension",
        priority=25,
        items=[
            ProcessingItem(
                identifier="splunk_windows_ps_script_eventid",
                transformation=AddConditionTransformation({"EventID": 4104}),
                rule_conditions=[
                    LogsourceCondition(category="ps_script", product="windows")
                ],
            ),
            ProcessingItem(
                identifier="splunk_aws_cloudtrail_sourcetype",
                transformation=AddConditionTransformation(
                    {"sourcetype": "aws:cloudtrail"}
                ),
                rule_conditions=[
                    LogsourceCondition(product="aws", service="cloudtrail")
                ],
            ),
        ],
    )
    return base + extra


class DuckDBBackend(TextQueryBackend):
    """pySigma backend generating DuckDB-compatible SQL queries."""

    identifier: ClassVar[str] = "duckdb"
    name: ClassVar[str] = "DuckDB SQL Backend"
    formats: ClassVar[dict[str, str]] = {
        "default": "Standard DuckDB SELECT queries",
    }

    parenthesize: bool = True
    group_expression: ClassVar[str] = "({expr})"

    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = "="

    field_quote: ClassVar[str | None] = '"'
    field_quote_pattern: ClassVar[Any] = None
    field_escape: ClassVar[str | None] = '"'
    field_escape_quote: ClassVar[bool] = True

    str_quote: ClassVar[str] = "'"
    escape_char: ClassVar[str | None] = "\\"
    wildcard_multi: ClassVar[str | None] = "%"
    wildcard_single: ClassVar[str | None] = "_"
    add_escaped: ClassVar[str] = "\\"

    eq_expression: ClassVar[str] = "LOWER(CAST({field} AS VARCHAR)) = LOWER({value})"
    wildcard_match_expression: ClassVar[str] = (
        "CAST({field} AS VARCHAR) ILIKE '{value}' ESCAPE '\\'"
    )
    case_sensitive_match_expression: ClassVar[str] = (
        "CAST({field} AS VARCHAR) LIKE '{value}' ESCAPE '\\'"
    )

    re_expression: ClassVar[str] = "regexp_matches(CAST({field} AS VARCHAR), '{regex}')"
    re_escape_char: ClassVar[str] = ""
    re_escape: ClassVar[list[str]] = []
    re_escape_escape_char: bool = False
    re_flag_prefix: bool = True

    bool_values: ClassVar[dict[bool, str | None]] = {
        True: "TRUE",
        False: "FALSE",
    }

    compare_op_expression: ClassVar[str] = "TRY_CAST({field} AS DOUBLE) {operator} {value}"
    compare_operators: ClassVar[dict[CompareOperators, str] | None] = {
        CompareOperators.LT: "<",
        CompareOperators.LTE: "<=",
        CompareOperators.GT: ">",
        CompareOperators.GTE: ">=",
    }

    field_null_expression: ClassVar[str] = "{field} IS NULL"
    field_exists_expression: ClassVar[str] = "{field} IS NOT NULL"
    field_not_exists_expression: ClassVar[str] = "{field} IS NULL"

    field_equals_field_expression: ClassVar[str | None] = (
        "LOWER(CAST({field1} AS VARCHAR)) = LOWER(CAST({field2} AS VARCHAR))"
    )
    field_equals_field_startswith_expression: ClassVar[str | None] = (
        "CAST({field1} AS VARCHAR) ILIKE "
        "REPLACE(REPLACE(REPLACE(CAST({field2} AS VARCHAR), '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '%' ESCAPE '\\'"
    )
    field_equals_field_endswith_expression: ClassVar[str | None] = (
        "CAST({field1} AS VARCHAR) ILIKE '%' || "
        "REPLACE(REPLACE(REPLACE(CAST({field2} AS VARCHAR), '\\', '\\\\'), '%', '\\%'), '_', '\\_') ESCAPE '\\'"
    )
    field_equals_field_contains_expression: ClassVar[str | None] = (
        "CAST({field1} AS VARCHAR) ILIKE '%' || "
        "REPLACE(REPLACE(REPLACE(CAST({field2} AS VARCHAR), '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '%' ESCAPE '\\'"
    )

    null_safe_expression: ClassVar[str] = "COALESCE(({expr}), FALSE)"
    default_table: str = TABLE_SYSMON

    def __init__(
        self,
        processing_pipeline: ProcessingPipeline | None = None,
        collect_errors: bool = False,
        default_table: str = TABLE_SYSMON,
        **backend_options: Any,
    ) -> None:
        self.default_table = default_table
        super().__init__(
            processing_pipeline=processing_pipeline or duckdb_logsource_pipeline(),
            collect_errors=collect_errors,
            **backend_options,
        )

    def convert_value_str(
        self, s: SigmaString, state: ConversionState, no_quote: bool = False
    ) -> str:
        """Convert a SigmaString with DuckDB single-quote and backslash escaping."""
        converted = s.convert(
            self.escape_char,
            self.wildcard_multi,
            self.wildcard_single,
            self.add_escaped,
            self.filter_chars,
        )
        converted = converted.replace("'", "''")
        if self.decide_string_quoting(s) and not no_quote:
            return self.quote_string(converted)
        return converted

    def convert_value_re(
        self, r: SigmaRegularExpression, state: ConversionState
    ) -> str:
        """Escape single quotes inside regex patterns embedded into SQL strings."""
        pattern = super().convert_value_re(r, state)
        assert isinstance(pattern, str)
        return pattern.replace("'", "''")

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        """Use ILIKE whenever wildcards or LIKE-escape characters are present."""
        field = self.escape_and_quote_field(cond.field)
        value = cond.value
        assert isinstance(value, SigmaString)
        if value.contains_special() or any(
            ch in value
            for ch in (self.wildcard_multi, self.wildcard_single, self.escape_char)
            if ch
        ):
            return self.wildcard_match_expression.format(
                field=field,
                value=self.convert_value_str(value, state, no_quote=True),
            )
        return self.eq_expression.format(
            field=field,
            value=self.convert_value_str(value, state),
        )

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        """Use case-sensitive LIKE for |cased modifiers."""
        field = self.escape_and_quote_field(cond.field)
        value = cond.value
        assert isinstance(value, SigmaString)
        return self.case_sensitive_match_expression.format(
            field=field,
            value=self.convert_value_str(value, state, no_quote=True),
        )

    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        """Match both native SQL booleans and stringified boolean telemetry fields."""
        field = self.escape_and_quote_field(cond.field)
        assert isinstance(cond.value, SigmaBool)
        text_val = "'true'" if cond.value.boolean else "'false'"
        return f"LOWER(CAST({field} AS VARCHAR)) = {text_val}"

    def convert_condition_not(
        self, cond: ConditionNOT, state: ConversionState
    ) -> str | None:
        """Keep SQL three-valued NULL comparisons two-valued across NOT boundaries."""
        arg = cond.args[0]
        if arg is None:
            return None
        negated_group = arg.__class__ in self.precedence
        expr = (
            self.convert_condition_group(arg, state)
            if negated_group
            else self.convert_condition(arg, state)
        )
        if expr is None:
            return None
        if not negated_group:
            expr = self.group_expression.format(expr=expr)
        return (
            self.not_token
            + self.token_separator
            + self.null_safe_expression.format(expr=expr)
        )

    def resolve_table(self, state: ConversionState | None = None) -> str:
        """Return the DuckDB target table resolved from pipeline state."""
        if state is not None and state.processing_state.get("table"):
            return str(state.processing_state["table"])
        if hasattr(self, "last_processing_pipeline") and self.last_processing_pipeline.state.get("table"):
            return str(self.last_processing_pipeline.state["table"])
        return self.default_table

    def finalize_query_default(
        self,
        rule: SigmaRule,
        query: Any,
        index: int,
        state: ConversionState,
    ) -> str:
        """Wrap condition expression into a full SELECT query targeting the rule's log table."""
        table = self.resolve_table(state)
        return f"SELECT * FROM {table} WHERE {query}"
