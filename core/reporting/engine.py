"""Reporting engine (First.md §4.7).

Builds reports from collected data and exports them as JSON, JSONL,
Markdown, HTML, or CSV, with optional ZIP evidence packaging.

JSON output is reproducible: given the same input (including the same
``generated_at``), it produces byte-identical output.
"""

from __future__ import annotations

import csv
import html
import io
import json
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class Report:
    """A generated report, ready for export in any supported format."""

    title: str
    generated_at: str
    module_runs: list[dict[str, Any]] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    statistics: dict[str, Any] = field(default_factory=dict)


class ReportEngine:
    """Build and export reports."""

    # ------------------------------------------------------------------ building

    def build_report(
        self,
        title: str,
        *,
        generated_at: str | None = None,
        module_runs: list[dict[str, Any]] | None = None,
        observations: list[dict[str, Any]] | None = None,
        events: list[dict[str, Any]] | None = None,
        findings: list[dict[str, Any]] | None = None,
        evidence: list[dict[str, Any]] | None = None,
        statistics: dict[str, Any] | None = None,
    ) -> Report:
        return Report(
            title=title,
            generated_at=generated_at or _utc_now(),
            module_runs=list(module_runs or []),
            observations=list(observations or []),
            events=list(events or []),
            findings=list(findings or []),
            evidence=list(evidence or []),
            statistics=dict(statistics or {}),
        )

    def as_dict(self, report: Report) -> dict[str, Any]:
        return {
            "title": report.title,
            "generated_at": report.generated_at,
            "module_runs": report.module_runs,
            "observations": report.observations,
            "events": report.events,
            "findings": report.findings,
            "evidence": report.evidence,
            "statistics": report.statistics,
        }

    # ------------------------------------------------------------------ exporters

    def export_json(self, report: Report) -> bytes:
        """Serialize to JSON. Deterministic (sorted keys, stable formatting)."""
        payload = self.as_dict(report)
        return (
            json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
            + "\n"
        ).encode("utf-8")

    def export_jsonl(self, report: Report) -> bytes:
        """Serialize findings as JSONL (one JSON object per line)."""
        out = io.StringIO()
        for finding in report.findings:
            out.write(json.dumps(finding, sort_keys=True, default=str) + "\n")
        return out.getvalue().encode("utf-8")

    def export_markdown(self, report: Report) -> str:
        lines: list[str] = []
        lines.append(f"# {html.escape(report.title)}")
        lines.append(f"Generated: {report.generated_at}")
        lines.append("")
        lines.append("## Summary")
        lines.append(f"- Module runs: {len(report.module_runs)}")
        lines.append(f"- Observations: {len(report.observations)}")
        lines.append(f"- Events: {len(report.events)}")
        lines.append(f"- Findings: {len(report.findings)}")
        lines.append(f"- Evidence items: {len(report.evidence)}")
        lines.append("")
        if report.findings:
            lines.append("## Findings")
            lines.append(
                "| ID | Rule | Module | Severity | Confidence | Status | Title |"
            )
            lines.append("|---|---|---|---|---|---|---|")
            for f in report.findings:
                lines.append(
                    "| {id} | {rule} | {module} | {sev} | {conf} | {status} | {title} |".format(
                        id=html.escape(str(f.get("finding_id", ""))),
                        rule=html.escape(str(f.get("rule_id", ""))),
                        module=html.escape(str(f.get("module_id", ""))),
                        sev=html.escape(str(f.get("severity", ""))),
                        conf=html.escape(str(f.get("confidence", ""))),
                        status=html.escape(str(f.get("status", ""))),
                        title=html.escape(str(f.get("title", ""))),
                    )
                )
            lines.append("")
        if report.statistics:
            lines.append("## Statistics")
            for key, value in report.statistics.items():
                lines.append(f"- {html.escape(str(key))}: {html.escape(str(value))}")
            lines.append("")
        return "\n".join(lines)

    def export_html(self, report: Report) -> str:
        def row(values: list[str]) -> str:
            return (
                "<tr>"
                + "".join(f"<td>{html.escape(str(v))}</td>" for v in values)
                + "</tr>"
            )

        findings_html = ""
        if report.findings:
            headers = [
                "ID",
                "Rule",
                "Module",
                "Severity",
                "Confidence",
                "Status",
                "Title",
            ]
            findings_html = (
                "<table><thead><tr>"
                + "".join(f"<th>{h}</th>" for h in headers)
                + "</tr></thead><tbody>"
            )
            for f in report.findings:
                findings_html += row(
                    [
                        f.get("finding_id", ""),
                        f.get("rule_id", ""),
                        f.get("module_id", ""),
                        f.get("severity", ""),
                        f.get("confidence", ""),
                        f.get("status", ""),
                        f.get("title", ""),
                    ]
                )
            findings_html += "</tbody></table>"

        return (
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            f"<title>{html.escape(report.title)}</title></head><body>"
            f"<h1>{html.escape(report.title)}</h1>"
            f"<p>Generated: {html.escape(report.generated_at)}</p>"
            f"<p>Module runs: {len(report.module_runs)}</p>"
            f"<p>Observations: {len(report.observations)}</p>"
            f"<p>Events: {len(report.events)}</p>"
            f"<p>Findings: {len(report.findings)}</p>"
            f"<p>Evidence items: {len(report.evidence)}</p>"
            + findings_html
            + "</body></html>"
        )

    def export_csv(self, columns: list[str], rows: list[dict[str, Any]]) -> bytes:
        """Export a tabular inventory to RFC 4180 CSV."""
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in columns})
        return out.getvalue().encode("utf-8")

    def package_zip(
        self,
        report: Report,
        evidence_files: dict[str, bytes] | None = None,
    ) -> bytes:
        """Package the report (as JSON) plus optional evidence files into a ZIP."""
        buffer = io.BytesIO()
        with zipfile.ZipFile(
            buffer, mode="w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            archive.writestr("report.json", self.export_json(report))
            for name, data in (evidence_files or {}).items():
                archive.writestr(f"evidence/{name}", data)
        return buffer.getvalue()
