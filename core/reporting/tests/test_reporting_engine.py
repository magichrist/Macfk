"""Tests for the Reporting Engine (T-01-09).

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import csv
import io
import json
import zipfile

from core.reporting.engine import Report, ReportEngine


def _report() -> Report:
    engine = ReportEngine()
    return engine.build_report(
        "Sample Module Report",
        generated_at="2026-01-01T00:00:00+00:00",
        module_runs=[
            {"module_id": "proc_hunter", "status": "SUCCESS", "run_id": "run-1"}
        ],
        observations=[
            {
                "observation_id": "obs-1",
                "module_id": "proc_hunter",
                "object_type": "process",
                "object_identifier": "1234",
            }
        ],
        findings=[
            {
                "finding_id": "f-1",
                "rule_id": "MAC-PERSIST-001",
                "module_id": "persistence_hunter",
                "severity": "HIGH",
                "confidence": "HIGH",
                "status": "new",
                "title": "Suspicious LaunchAgent",
                "description": "An enabled persistence item references /tmp.",
            }
        ],
        evidence=[
            {
                "evidence_id": "e-1",
                "source": "collector",
                "sha256": "0" * 64,
                "size": 42,
                "integrity_status": "verified",
            }
        ],
        statistics={"findings_by_severity": {"HIGH": 1}},
    )


def test_json_export_is_byte_stable() -> None:
    engine = ReportEngine()
    report = _report()
    first = engine.export_json(report)
    second = engine.export_json(report)
    assert first == second
    # Regenerating an equal report produces byte-identical output.
    other = engine.build_report(
        "Sample Module Report",
        generated_at="2026-01-01T00:00:00+00:00",
        module_runs=report.module_runs,
        observations=report.observations,
        events=report.events,
        findings=report.findings,
        evidence=report.evidence,
        statistics=report.statistics,
    )
    assert engine.export_json(other) == first


def test_json_export_parses_and_contains_content() -> None:
    engine = ReportEngine()
    report = _report()
    data = json.loads(engine.export_json(report))
    assert data["title"] == "Sample Module Report"
    assert data["generated_at"] == "2026-01-01T00:00:00+00:00"
    assert data["findings"][0]["rule_id"] == "MAC-PERSIST-001"
    assert data["statistics"]["findings_by_severity"]["HIGH"] == 1


def test_jsonl_export_one_line_per_finding() -> None:
    engine = ReportEngine()
    report = _report()
    data = engine.export_jsonl(report)
    lines = data.decode("utf-8").splitlines()
    assert len(lines) == len(report.findings)
    for line in lines:
        json.loads(line)


def test_markdown_contains_title_and_findings() -> None:
    engine = ReportEngine()
    report = _report()
    md = engine.export_markdown(report)
    assert "# Sample Module Report" in md
    assert "Suspicious LaunchAgent" in md
    assert "MAC-PERSIST-001" in md
    assert "HIGH" in md


def test_html_contains_title_and_findings() -> None:
    engine = ReportEngine()
    report = _report()
    html_out = engine.export_html(report)
    assert "Sample Module Report" in html_out
    assert "Suspicious LaunchAgent" in html_out
    assert "<table" in html_out


def test_csv_export_handles_special_characters() -> None:
    engine = ReportEngine()
    columns = ["finding_id", "title", "note"]
    rows = [
        {"finding_id": "f-1", "title": "has, comma", "note": 'has "quote"'},
        {"finding_id": "f-2", "title": "normal", "note": ""},
    ]
    data = engine.export_csv(columns, rows)
    text = data.decode("utf-8")
    reader = csv.DictReader(io.StringIO(text))
    parsed = list(reader)
    assert parsed[0]["title"] == "has, comma"
    assert parsed[0]["note"] == 'has "quote"'
    assert parsed[1]["finding_id"] == "f-2"


def test_zip_package_contains_report_and_evidence() -> None:
    engine = ReportEngine()
    report = _report()
    bundle = engine.package_zip(
        report,
        evidence_files={"sample.txt": b"evidence content"},
    )
    assert zipfile.is_zipfile(io.BytesIO(bundle))
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        names = set(archive.namelist())
        assert "report.json" in names
        assert "evidence/sample.txt" in names
        assert archive.read("evidence/sample.txt") == b"evidence content"
        json.loads(archive.read("report.json"))


def test_report_dataclass_defaults() -> None:
    report = Report(title="t", generated_at="2026-01-01T00:00:00+00:00")
    assert report.findings == []
    assert report.statistics == {}
