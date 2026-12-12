"""Export suite replay results to JSON, Markdown CI summary, and standalone HTML."""

from __future__ import annotations

import html
from pathlib import Path

from dac_bench.models import SuiteReplayReport


def render_markdown_summary(report: SuiteReplayReport) -> str:
    """Render a concise Markdown summary suitable for GitHub Actions job summaries."""
    badge = "PASS" if report.ci_passed else "FAIL"
    lines = [
        f"# Detection-as-Code CI Report ({badge})",
        "",
        f"- **Rules Evaluated:** {report.total_rules} ({report.passed_rules} passed, {report.failed_rules} failed)",
        f"- **Telemetry Events Replayed:** {report.total_events}",
        f"- **Overall Precision:** {report.overall_precision:.2%}",
        f"- **Overall Recall:** {report.overall_recall:.2%}",
        f"- **Overall F1:** {report.overall_f1:.2%}",
        f"- **Overall FPR:** {report.overall_fpr:.2%}",
        f"- **Gates:** min_precision={report.thresholds.min_precision:.2f}, min_recall={report.thresholds.min_recall:.2f}, max_fpr={report.thresholds.max_fpr:.2f}",
        "",
        "## Per-Rule Metrics",
        "",
        "| Rule | Level | Table | Techniques | TP | FP | FN | Precision | Recall | FPR | Gate |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for r in report.rule_results:
        techs = ", ".join(r.attack_techniques) or "-"
        gate = "PASS" if r.passed else "FAIL"
        lines.append(
            f"| {r.title} | {r.level} | `{r.table_name}` | {techs} | {r.tp} | {r.fp} | {r.fn} | "
            f"{r.precision:.2%} | {r.recall:.2%} | {r.fpr:.2%} | {gate} |"
        )
    return "\n".join(lines) + "\n"


def render_html_report(report: SuiteReplayReport) -> str:
    """Generate a self-contained static HTML coverage and replay report."""
    status_color = "#10b981" if report.ci_passed else "#ef4444"
    status_label = "CI GATE PASSED" if report.ci_passed else "CI GATE FAILED"
    rows = []
    for r in report.rule_results:
        gate_color = "#10b981" if r.passed else "#ef4444"
        gate_text = "PASS" if r.passed else "FAIL"
        rows.append(
            "<tr>"
            f"<td><strong>{html.escape(r.title)}</strong><br><small>{html.escape(r.rule_id)}</small></td>"
            f"<td>{html.escape(r.level)}</td>"
            f"<td><code>{html.escape(r.table_name)}</code></td>"
            f"<td>{html.escape(', '.join(r.attack_techniques))}</td>"
            f"<td>{r.tp}</td><td>{r.fp}</td><td>{r.fn}</td>"
            f"<td>{r.precision:.1%}</td><td>{r.recall:.1%}</td><td>{r.fpr:.1%}</td>"
            f"<td style='color:{gate_color};font-weight:700'>{gate_text}</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Detection-as-Code CI Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 32px; }}
    .banner {{ display: flex; justify-content: space-between; align-items: center; background: #1e293b; padding: 20px 24px; border-radius: 12px; border-left: 6px solid {status_color}; }}
    .cards {{ display: grid; grid-template-columns: repeat(4, minmax(140px, 1fr)); gap: 16px; margin: 20px 0; }}
    .card {{ background: #1e293b; padding: 16px; border-radius: 10px; }}
    .card .val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 12px 14px; border-bottom: 1px solid #334155; text-align: left; font-size: 14px; }}
    th {{ background: #0b1220; color: #94a3b8; font-weight: 600; }}
    code {{ background: #0b1220; padding: 2px 6px; border-radius: 4px; }}
  </style>
</head>
<body>
  <div class="banner">
    <div>
      <h1 style="margin:0;">Detection-as-Code Replay Report</h1>
      <p style="margin:6px 0 0;color:#94a3b8;">Generated {html.escape(report.generated_at)}</p>
    </div>
    <div style="font-weight:700;color:{status_color};font-size:18px;">{status_label}</div>
  </div>
  <div class="cards">
    <div class="card"><div style="color:#94a3b8;font-size:13px;">Rules Passed</div><div class="val">{report.passed_rules} / {report.total_rules}</div></div>
    <div class="card"><div style="color:#94a3b8;font-size:13px;">Overall Precision</div><div class="val">{report.overall_precision:.1%}</div></div>
    <div class="card"><div style="color:#94a3b8;font-size:13px;">Overall Recall</div><div class="val">{report.overall_recall:.1%}</div></div>
    <div class="card"><div style="color:#94a3b8;font-size:13px;">Overall FPR</div><div class="val">{report.overall_fpr:.1%}</div></div>
  </div>
  <table>
    <thead>
      <tr><th>Rule</th><th>Level</th><th>Table</th><th>ATT&amp;CK</th><th>TP</th><th>FP</th><th>FN</th><th>Precision</th><th>Recall</th><th>FPR</th><th>Gate</th></tr>
    </thead>
    <tbody>{"".join(rows)}</tbody>
  </table>
</body>
</html>
"""


def write_reports(report: SuiteReplayReport, output_dir: Path) -> dict[str, Path]:
    """Write JSON, Markdown, and HTML artifacts to output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "suite_report.json"
    md_path = output_dir / "summary.md"
    html_path = output_dir / "report.html"

    json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_summary(report), encoding="utf-8")
    html_path.write_text(render_html_report(report), encoding="utf-8")
    return {"json": json_path, "markdown": md_path, "html": html_path}
