"""Report rendering in Markdown and interactive jQuery/Tailwind HTML."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from .models import AuditReport, Severity


def render_markdown_report(report: AuditReport) -> str:
    lines: list[str] = [
        f"# Audit Report: {report.project_name}",
        "",
        f"- **Verdict:** `{report.verdict.value}`",
        f"- **V1 Production Ready:** `{'YES' if report.v1_ready else 'NO (REJECTED)'}`",
        f"- **Overall Score:** `{report.overall_score}/100`",
        f"- **Project Kind:** `{report.inventory.project_kind.value}`",
        f"- **Source LoC / Test LoC:** `{report.inventory.source_loc}` / `{report.inventory.test_loc}` ({len(report.inventory.test_files)} test files, {report.runtime.passed_count} executed passing)",
        f"- **Languages / Frameworks:** `{', '.join(report.inventory.languages) or 'None'}` | `{', '.join(report.inventory.frameworks) or 'None'}`",
        "",
        "## Veto Gates (Zero-Tolerance)",
        "",
        "| Gate | Name | Status | Reason |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for g in report.veto_gates:
        status = "PASS" if g.passed else "**FAIL (VETO)**"
        lines.append(f"| `{g.gate_id}` | {g.name} | {status} | {g.reason} |")

    lines.extend(["", "## Pillar Breakdown", "", "| Pillar | Weight | Score | Summary |", "| :--- | :--- | :--- | :--- |"])
    for p in report.pillars:
        lines.append(f"| {p.name} | {int(p.weight * 100)}% | `{p.raw_score}/100` | {p.summary} |")

    if report.findings:
        lines.extend(["", f"## Findings ({len(report.findings)})", ""])
        for f in report.findings[:50]:
            loc = f" (`{f.file_path}:{f.line_number}`)" if f.file_path else ""
            lines.append(f"- **[{f.severity.value}] `{f.rule_id}`**{loc}: {f.title} — {f.message}")

    if report.required_upgrades:
        lines.extend(["", "## Required Major V1 Upgrades", ""])
        for idx, up in enumerate(report.required_upgrades, 1):
            lines.append(f"{idx}. {up}")

    return "\n".join(lines) + "\n"


def render_portfolio_markdown(reports: Iterable[AuditReport]) -> str:
    rep_list = sorted(reports, key=lambda r: (r.v1_ready, r.overall_score), reverse=True)
    ready_count = sum(1 for r in rep_list if r.v1_ready)
    lines: list[str] = [
        "# Portfolio Strict Production Audit Summary",
        "",
        f"- **Total Audited:** {len(rep_list)}",
        f"- **V1 Production Ready:** {ready_count}",
        f"- **Rejected / Needs Upgrades:** {len(rep_list) - ready_count}",
        "",
        "| Project | Kind | Score | Source LoC | Tests (Exec Pass) | Failed Vetoes | Verdict |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in rep_list:
        failed_v = sum(1 for g in r.veto_gates if not g.passed)
        crit = sum(1 for f in r.findings if f.severity == Severity.CRITICAL)
        lines.append(
            f"| `{r.project_name}` | `{r.inventory.project_kind.value}` | `{r.overall_score}` | "
            f"`{r.inventory.source_loc}` | `{len(r.inventory.test_files)} ({r.runtime.passed_count} pass)` | "
            f"`{failed_v}` (Crit: {crit}) | **{r.verdict.value}** |"
        )
    lines.append("")
    for r in rep_list:
        lines.append("---")
        lines.append("")
        lines.append(render_markdown_report(r))
    return "\n".join(lines)


def render_portfolio_html(reports: Iterable[AuditReport]) -> str:
    template_path = Path(__file__).parent / "templates" / "dashboard.html"
    template = template_path.read_text(encoding="utf-8")
    data = [r.to_dict() for r in reports]
    payload_json = (
        json.dumps(data)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return template.replace("__AUDIT_PAYLOAD__", payload_json)
