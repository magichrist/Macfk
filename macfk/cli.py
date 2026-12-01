"""``macfk`` — MacSOC analyst workbench CLI.

Analyst-oriented command hierarchy wrapping :class:`core.api.protocol.MacSOCCoreAPI`:

    macfk scan host
    macfk hunt processes
    macfk inspect process 1234
    macfk findings list --severity high
    macfk tools list
    macfk tools doctor

All commands are read-only: there is no kill, delete, quarantine, or
remediation surface. Data goes to stdout; headers, summaries, progress, and
errors go to stderr. ``--json``/``--jsonl`` produce pure machine output on
stdout (safe to pipe into ``jq``).

Global output flags (``--json``, ``--jsonl``, ``--format``,
``-w``/``--write``, ``--no-color``, ``--quiet``, ``--verbose``) work *before or
after* the subcommand::

    macfk --json tools list
    macfk tools list --json

Internal module IDs (``proc_hunter``, ``net_hunter``, ...) are mapped to
analyst commands internally and are not the primary user interface. ``macfk run
<id>`` executes a module directly; the remaining old command vocabulary is kept
as deprecated aliases that emit a hint.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import typer
from typer import Context, Option, Typer
from typer.core import TyperGroup

from core.analysis import analyse_export
from core.diff import diff_exports
from macfk import __version__
from macfk.design import AMBER, PHOSPHOR, TEXT_MUTED
from macfk.output import (
    Column,
    OutputConfig,
    OutputFormat,
    Renderer,
    human_size,
    severity,
    severity_tone,
    short,
    status,
    status_tone,
    yes_no,
    yes_no_tone,
)
from macfk.progress import module_progress

EXIT_SUCCESS = 0
EXIT_ERROR = 1
EXIT_INVALID = 2
EXIT_RUN_FAILED = 3
EXIT_NOT_FOUND = 4

DEFAULT_MODULES_DIR = "modules"
DEFAULT_DB = "macsoc.db"

# --------------------------------------------------------------------------- output plumbing


class MacfkGroup(TyperGroup):
    """Group that accepts global output flags before *or* after a subcommand.

    Typer/Click normally only parses group options before the subcommand. Users
    naturally type ``macfk list --json``, so the known global flags are
    extracted from anywhere in argv, stored on ``ctx.obj``, and the remainder
    is handed to Click for normal subcommand dispatch.
    """

    _FLAGS = {
        "--json": OutputFormat.JSON,
        "--jsonl": OutputFormat.JSONL,
        "--plain": OutputFormat.PLAIN,
        "--csv": OutputFormat.CSV,
        "--markdown": OutputFormat.MARKDOWN,
        "--html": OutputFormat.HTML,
        "--no-color": "no_color",
        "--quiet": "quiet",
        "-q": "quiet",
        "--verbose": "verbose",
        "-v": "verbose",
    }
    _VALUE_FLAGS = {"--format", "-f", "--write", "-w"}

    def parse_args(self, ctx: Context, args: list[str]) -> list[str]:
        config = OutputConfig()
        remaining: list[str] = []
        index = 0
        while index < len(args):
            token = args[index]
            flag = self._FLAGS.get(token)
            if flag is not None:
                if flag == "no_color":
                    config.color = False
                elif flag == "quiet":
                    config.quiet = True
                elif flag == "verbose":
                    config.verbose = True
                else:
                    config.fmt = flag  # type: ignore[assignment]
            elif token in self._VALUE_FLAGS:
                if index + 1 < len(args):
                    nxt = args[index + 1]
                    if token in ("--format", "-f"):
                        try:
                            config.fmt = OutputFormat(nxt.lower())
                        except ValueError:
                            remaining.extend([token, nxt])
                    else:  # --write / -w
                        config.output = nxt
                    index += 1
                else:
                    remaining.append(token)
            elif token.startswith("--format="):
                try:
                    config.fmt = OutputFormat(token.split("=", 1)[1].lower())
                except ValueError:
                    remaining.append(token)
            elif token.startswith("--write="):
                config.output = token.split("=", 1)[1]
            else:
                remaining.append(token)
            index += 1
        ctx.obj = config
        return super().parse_args(ctx, remaining)


app = Typer(
    name="macfk",
    help="MacSOC — modular macOS blue-team & DFIR workbench.",
    cls=MacfkGroup,
    no_args_is_help=False,
    add_completion=True,
)


def _obj(ctx: Context) -> OutputConfig | Renderer:
    """Walk the context chain to find the parsed output config/renderer."""
    node: Context | None = ctx
    while node is not None:
        if isinstance(node.obj, (OutputConfig, Renderer)):
            return node.obj
        node = node.parent
    return OutputConfig()


def _out(ctx: Context) -> Renderer:
    obj = _obj(ctx)
    if isinstance(obj, Renderer):
        return obj
    renderer = Renderer(obj)
    # Store the renderer back on the root context so sub-commands reuse it.
    root = ctx
    while root.parent is not None:
        root = root.parent
    root.obj = renderer
    return renderer


def _core(
    modules_dir: str = DEFAULT_MODULES_DIR, db_path: str = DEFAULT_DB
) -> Any:
    """Build the production CoreAPI wrapper. Patchable by tests."""
    from core.api.protocol import MacSOCCoreAPI

    return MacSOCCoreAPI(modules_dir=modules_dir, db_path=db_path)


def _fail(out: Renderer, message: str, code: int = EXIT_ERROR) -> None:
    out.error(message)
    raise typer.Exit(code=code)


def _deprecated(out: Renderer, old: str, new: str) -> None:
    out.warning(f"Deprecated: `{old}` is deprecated, use `{new}` instead.")


def _scalar(value: Any) -> str:
    return getattr(value, "value", str(value))


def _finding_severity(finding: Any) -> str:
    if isinstance(finding, dict):
        sev = finding.get("severity")
    else:
        sev = getattr(finding, "severity", None)
    return str(getattr(sev, "value", sev)).upper()


def _finding_row(finding: Any) -> dict[str, Any]:
    data = finding.model_dump() if hasattr(finding, "model_dump") else dict(finding)
    return {
        "id": data.get("finding_id"),
        "rule": data.get("rule_id"),
        "severity": data.get("severity"),
        "confidence": data.get("confidence"),
        "status": data.get("status"),
        "title": data.get("title"),
        "module": data.get("module_id"),
        "first_seen": data.get("first_seen"),
    }


# --------------------------------------------------------------------------- columns


def _tool_columns(verbose: bool) -> list[Column]:
    columns = [
        Column("module", "MODULE", width=24, style=severity_tone("info")),
        Column("name", "NAME", width=26),
        Column("category", "CATEGORY", width=18),
        Column("healthy", "HEALTH", width=10, fmt=yes_no, tone=yes_no_tone),
        Column("description", "DESCRIPTION", width=52),
    ]
    if verbose:
        columns.append(Column("permissions_missing", "MISSING PERMISSIONS", width=26))
        columns.append(Column("dependencies", "MISSING DEPS", width=20))
    return columns


FINDING_COLUMNS = [
    Column("id", "ID", width=18, style=severity_tone("info")),
    Column("severity", "SEVERITY", width=11, fmt=severity, tone=severity_tone),
    Column("title", "TITLE", width=44),
    Column("module", "MODULE", width=20),
    Column("status", "STATUS", width=12, fmt=status, tone=status_tone),
    Column("confidence", "CONFIDENCE", width=11),
]


def _result_columns(verbose: bool) -> list[Column]:
    columns = [
        Column("module", "MODULE", width=22, style=severity_tone("info")),
        Column("status", "STATUS", width=11, fmt=status, tone=status_tone),
        Column("findings", "FINDINGS", width=9),
        Column("evidence", "EVIDENCE", width=9),
        Column("gaps", "GAPS", width=6),
        Column("description", "DESCRIPTION", width=46),
    ]
    if verbose:
        columns.append(Column("observations", "OBSERVATIONS", width=12))
        columns.append(Column("warnings", "WARNINGS", width=30))
        columns.append(Column("errors", "ERRORS", width=30))
    return columns


# --------------------------------------------------------------------------- module mapping


# Analyst command → internal module(s) (never exposed as the primary UI).
SCAN_MODULES: dict[str, list[str]] = {
    "host": ["system_profiler", "hardening_audit"],
    "processes": ["proc_hunter"],
    "network": ["net_hunter"],
    "persistence": ["persistence_hunter"],
    "security": ["hardening_audit", "system_profiler"],
}

HUNT_MODULES: dict[str, list[str]] = {
    "processes": ["proc_hunter"],
    "persistence": ["persistence_hunter"],
    "network": ["net_hunter"],
    "malware": ["malware_hunter"],
    "suspicious-files": ["malware_hunter"],
}

INSPECT_MODULES: dict[str, list[str]] = {
    "process": ["proc_hunter"],
    "file": ["malware_hunter"],
    "connection": ["net_hunter"],
}

MONITOR_MODULES: dict[str, list[str]] = {
    "processes": ["proc_hunter"],
    "network": ["net_hunter"],
    "filesystem": ["malware_hunter"],
}

COLLECT_MODULES: dict[str, list[str]] = {
    "triage": ["forensic_kit"],
    "forensic": ["forensic_kit"],
    "logs": ["log_hunter"],
}

MODULE_CATEGORY: dict[str, str] = {
    "proc_hunter": "Processes",
    "net_hunter": "Network",
    "malware_hunter": "Malware",
    "persistence_hunter": "Persistence",
    "forensic_kit": "Forensics",
    "log_hunter": "Forensics",
    "system_profiler": "System Security",
    "hardening_audit": "System Security",
    "device_hunter": "System Security",
    "vuln_hunter": "System Security",
    "account_hunter": "Privacy",
    "browser_hunter": "Privacy",
    "extension_hunter": "Privacy",
    "privacy_hunter": "Privacy",
    "data_guard": "Forensics",
    "honeypot": "Forensics",
}

CATEGORY_ORDER = [
    "Processes",
    "Network",
    "Malware",
    "Persistence",
    "Privacy",
    "Forensics",
    "System Security",
    "Other",
]


def _module_rows(core: Any, verbose: bool) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for view in core.list_modules():
        category = MODULE_CATEGORY.get(view.module_id, "Other")
        rows.append(
            {
                "module": view.module_id,
                "name": view.name,
                "category": category,
                "healthy": view.healthy,
                "description": view.description,
                "permissions_missing": list(view.permissions_missing or []),
                "dependencies": list(view.dependencies or []),
                "can_launch": view.can_launch,
                "last_execution": view.last_execution,
            }
        )
    rows.sort(key=lambda r: (CATEGORY_ORDER.index(r["category"]) if r["category"] in CATEGORY_ORDER else 99, r["name"]))
    return rows


# --------------------------------------------------------------------------- execution helper


def _run_modules(
    out: Renderer, core: Any, module_ids: list[str], context: dict[str, Any]
) -> tuple[list[Any], list[Any], list[Any], list[Any], str]:
    """Run one or more modules (read-only) and return their aggregated output."""
    out.progress(f"running {', '.join(module_ids)} …")
    findings: list[Any] = []
    evidence: list[Any] = []
    observations: list[Any] = []
    gaps: list[Any] = []
    statuses: list[str] = []
    for module_id in module_ids:
        try:
            result = asyncio.run(core.run_module(module_id, context=dict(context)))
        except Exception as exc:  # module failure must not crash the CLI
            out.error(f"module {module_id}: {exc}")
            statuses.append("error")
            continue
        findings.extend(result.findings)
        evidence.extend(result.evidence)
        observations.extend(result.observations)
        gaps.extend(result.collection_gaps)
        statuses.append(_scalar(result.status))

    if not statuses:
        overall = "error"
    elif any(s == "FAILED" or s == "error" for s in statuses):
        overall = "failed"
    elif any(s == "PARTIAL" for s in statuses):
        overall = "partial"
    else:
        overall = "success"
    return findings, evidence, observations, gaps, overall


def _evidence_rows(evidence: list[Any]) -> list[dict[str, Any]]:
    return [
        {
            "id": e.evidence_id,
            "source": e.source,
            "path": e.original_path,
            "size": e.size,
            "sha256": short(e.sha256, 12),
            "collected_at": e.collected_at,
        }
        for e in evidence
    ]


def _gaps_rows(gaps: list[Any]) -> list[dict[str, Any]]:
    return [
        {
            "resource": g.resource,
            "reason": g.reason,
            "permission": g.required_permission or "—",
        }
        for g in gaps
    ]


def _gap_dict_row(gap: dict[str, Any]) -> dict[str, Any]:
    """Render a collection gap that came from a JSON export (a dict, not a model)."""
    return {
        "resource": str(gap.get("resource") or "—"),
        "reason": str(gap.get("reason") or ""),
        "permission": str(gap.get("required_permission") or "—"),
    }


_ISO_TS_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)


def _short_timestamp(value: Any) -> str:
    """Render an ISO timestamp compactly: ``11-29 19:22:39.014``."""
    text = str(value or "")
    if not text:
        return "—"
    match = _ISO_TS_RE.search(text)
    raw = match.group(0) if match else text
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return raw
    short = dt.strftime("%m-%d %H:%M:%S")
    if dt.microsecond:
        short += f".{dt.microsecond // 1000:03d}"
    return short


def _compact_identifier(value: Any) -> str:
    """Shorten ISO timestamps embedded in identifiers such as object ids."""
    return _ISO_TS_RE.sub(lambda m: _short_timestamp(m.group(0)), str(value or ""))


def _short_evidence(ref: Any, module_id: str | None = None) -> str:
    """Drop the leading module id from an evidence reference for compact tables.

    ``log_hunter:unified_log:tcc_change:pid627`` becomes
    ``unified_log:tcc_change:pid627``. The full reference stays intact in the
    analysis JSON export; only human tables are shortened. The module id is
    matched when available, otherwise the first module-style segment is
    stripped so exports from any module render consistently.
    """
    text = str(ref or "")
    if module_id and text.startswith(f"{module_id}:"):
        return text[len(module_id) + 1 :]
    parts = text.split(":", 2)
    if (
        len(parts) == 3
        and re.fullmatch(r"[a-z][a-z0-9_]*", parts[0] or "")
        and "/" not in parts[0]
    ):
        return f"{parts[1]}:{parts[2]}"
    return text


def _entity_sample(item: Any) -> str:
    """Pick a readable sample value from a pivot entity (dict or scalar)."""
    if isinstance(item, dict):
        if item.get("name") and item.get("pid") is not None:
            return f"{item['name']} (PID {item['pid']})"
        value = (
            item.get("local")
            or item.get("remote")
            or item.get("process_name")
            or item.get("path")
            or item.get("name")
            or item.get("bundle_id")
            or item.get("pid")
            or item
        )
        return str(value)
    return str(item)


EVIDENCE_COLUMNS = [
    Column("id", "EVIDENCE ID", width=18, style=severity_tone("info")),
    Column("source", "SOURCE", width=20),
    Column("path", "PATH", width=44),
    Column("size", "SIZE", width=10, fmt=human_size),
    Column("sha256", "SHA-256", width=14),
    Column("collected_at", "COLLECTED", width=24),
]

GAPS_COLUMNS = [
    Column("resource", "RESOURCE", width=40),
    Column("reason", "REASON", width=50),
    Column("permission", "PERMISSION", width=14),
]


def _render_run_result(
    out: Renderer,
    title: str,
    findings: list[Any],
    evidence: list[Any],
    gaps: list[Any],
    overall: str,
) -> int:
    """Render a module-run result.

    Machine formats emit a single JSON document (or one JSONL line per
    finding) so stdout stays parseable; the table rendering keeps the
    human-friendly sections.
    """
    if out.config.fmt is OutputFormat.JSON:
        out.json(
            {
                "status": overall,
                "title": title,
                "findings": [_finding_row(f) for f in findings],
                "evidence": _evidence_rows(evidence),
                "gaps": _gaps_rows(gaps),
            }
        )
        return EXIT_RUN_FAILED if overall in ("failed", "error") else EXIT_SUCCESS
    if out.config.fmt is OutputFormat.JSONL:
        out.jsonl([_finding_row(f) for f in findings])
        return EXIT_RUN_FAILED if overall in ("failed", "error") else EXIT_SUCCESS

    out.header(title)
    tone = status_tone(overall)
    out.summary(
        f"{status(overall)} — {len(findings)} finding(s), "
        f"{len(evidence)} evidence, {len(gaps)} collection gap(s)",
        tone,
    )
    if findings:
        out.rows([_finding_row(f) for f in findings], FINDING_COLUMNS, title="Findings")
    if evidence:
        out.rows(_evidence_rows(evidence), EVIDENCE_COLUMNS, title="Evidence")
    if gaps:
        out.rows(_gaps_rows(gaps), GAPS_COLUMNS, title="Collection gaps")
    if overall in ("failed", "error"):
        return EXIT_RUN_FAILED
    return EXIT_SUCCESS


# --------------------------------------------------------------------------- scan


scan_app = Typer(help="Host security assessment.")
app.add_typer(scan_app, name="scan")


@scan_app.command()
def host(
    ctx: Context,
    severity: str | None = Option(None, "--severity", help="Filter findings by severity."),
    limit: int = Option(50, "--limit", help="Max rows; 0 = all."),
) -> None:
    """General host security assessment.

    Runs the system profiler and hardening audit modules and surfaces the
    resulting posture findings.

    ## Examples

      # Assess overall host security posture
      macfk scan host

      # Only high/critical findings as JSON
      macfk scan host --severity HIGH --json

      # Write results to a file
      macfk scan host -w /tmp/host-scan.json

    ## Output

      Findings go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 3 command/run failed
    """
    out = _out(ctx)
    core = _core()
    module_ids = SCAN_MODULES["host"]
    context = {"scope": "host", "severity": severity, "limit": limit}
    findings, evidence, _obs, gaps, overall = _run_modules(out, core, module_ids, context)
    if severity:
        key = severity.upper()
        findings = [f for f in findings if _finding_severity(f) == key]
    shown = findings if limit == 0 else findings[:limit]
    raise typer.Exit(code=_render_run_result(out, "Scan: host", shown, evidence, gaps, overall))


def _scan_command(module_key: str, title: str, example: str) -> Any:
    def command(
        ctx: Context,
        severity: str | None = Option(None, "--severity", help="Filter findings by severity."),
        limit: int = Option(50, "--limit", help="Max rows; 0 = all."),
    ) -> None:
        out = _out(ctx)
        core = _core()
        module_ids = SCAN_MODULES[module_key]
        context = {"scope": "scan", "target": module_key, "severity": severity, "limit": limit}
        findings, evidence, _obs, gaps, overall = _run_modules(out, core, module_ids, context)
        if severity:
            key = severity.upper()
            findings = [f for f in findings if _finding_severity(f) == key]
        shown = findings if limit == 0 else findings[:limit]
        raise typer.Exit(
            code=_render_run_result(out, f"Scan: {title}", shown, evidence, gaps, overall)
        )

    command.__name__ = module_key
    command.__doc__ = f"""{title} security assessment.

    Runs the {module_key.replace('-', ' ')} module(s) and surfaces posture findings.

    ## Examples

      {example}

      # Only high severity results as JSON
      macfk scan {module_key} --severity HIGH --json

      # Write results to a file
      macfk scan {module_key} -w /tmp/scan-{module_key}.json

    ## Output

      Findings go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 3 command/run failed · 4 not found
    """
    return command


scan_app.command(name="processes")(_scan_command("processes", "processes", "macfk scan processes"))
scan_app.command(name="network")(_scan_command("network", "network", "macfk scan network"))
scan_app.command(name="persistence")(_scan_command("persistence", "persistence", "macfk scan persistence"))
scan_app.command(name="security")(_scan_command("security", "security", "macfk scan security"))


# --------------------------------------------------------------------------- hunt


hunt_app = Typer(help="Targeted threat hunting.")
app.add_typer(hunt_app, name="hunt")


def _hunt_command(module_key: str, title: str, example: str) -> Any:
    def command(
        ctx: Context,
        all_users: bool = Option(False, "--all-users", help="Include all user accounts."),
        since: str | None = Option(None, "--since", help="Start of time window (24h, 7d, ISO)."),
        until: str | None = Option(None, "--until", help="End of time window (ISO)."),
        severity: str | None = Option(None, "--severity", help="Filter findings by severity."),
        limit: int = Option(50, "--limit", help="Max rows; 0 = all."),
    ) -> None:
        out = _out(ctx)
        core = _core()
        module_ids = HUNT_MODULES[module_key]
        context = {"scope": "hunt", "target": module_key, "all_users": all_users,
                   "since": since, "until": until, "severity": severity, "limit": limit}
        findings, evidence, _obs, gaps, overall = _run_modules(out, core, module_ids, context)
        if severity:
            key = severity.upper()
            findings = [
                f for f in findings
                if _finding_severity(f) == key
            ]
        shown = findings if limit == 0 else findings[:limit]
        raise typer.Exit(
            code=_render_run_result(out, f"Hunt: {title}", shown, evidence, gaps, overall)
        )

    command.__name__ = module_key
    command.__doc__ = f"""{title} threat hunting.

    Runs the {module_key.replace('-', ' ')} module(s) and surfaces findings.

    ## Examples

      {example}

      # Only high severity results as JSON
      macfk hunt {module_key} --severity HIGH --json

      # Write results to a file
      macfk hunt {module_key} -w /tmp/{module_key}.json

    ## Output

      Findings go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 3 command/run failed · 4 not found
    """
    return command


hunt_app.command(name="processes")(_hunt_command("processes", "processes", "macfk hunt processes"))
hunt_app.command(name="persistence")(_hunt_command("persistence", "persistence", "macfk hunt persistence --all-users"))
hunt_app.command(name="network")(_hunt_command("network", "network", "macfk hunt network --since 24h"))
hunt_app.command(name="malware")(_hunt_command("malware", "malware", "macfk hunt malware"))
hunt_app.command(name="suspicious-files")(_hunt_command("suspicious-files", "suspicious files", "macfk hunt suspicious-files"))


# --------------------------------------------------------------------------- inspect


inspect_app = Typer(help="Deep-dive on a single entity.")
app.add_typer(inspect_app, name="inspect")


@inspect_app.command(name="process")
def inspect_process(
    ctx: Context,
    identifier: str = typer.Argument(help="Process PID or name to investigate."),
) -> None:
    """Investigate a process by PID or name.

    ## Examples

      macfk inspect process 1234
      macfk inspect process syslogd --json
      macfk inspect process "My App" -w /tmp/process.json

    ## Output

      Process findings go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 3 command/run failed · 4 not found
    """
    out = _out(ctx)
    core = _core()
    context = {"scope": "inspect", "entity": "process", "identifier": identifier}
    findings, evidence, _obs, gaps, overall = _run_modules(out, core, INSPECT_MODULES["process"], context)
    raise typer.Exit(
        code=_render_run_result(out, f"Inspect: process {identifier}", findings, evidence, gaps, overall)
    )


@inspect_app.command(name="file")
def inspect_file(
    ctx: Context,
    path: str = typer.Argument(help="Filesystem path to investigate."),
) -> None:
    """Investigate a file or executable.

    ## Examples

      macfk inspect file /usr/bin/syslogd
      macfk inspect file /tmp/suspicious --json
      macfk inspect file ~/Downloads/unknown.app -w /tmp/file.json

    ## Output

      File findings go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 3 command/run failed · 4 not found
    """
    out = _out(ctx)
    core = _core()
    context = {"scope": "inspect", "entity": "file", "path": path}
    findings, evidence, _obs, gaps, overall = _run_modules(out, core, INSPECT_MODULES["file"], context)
    raise typer.Exit(
        code=_render_run_result(out, f"Inspect: file {path}", findings, evidence, gaps, overall)
    )
    findings, evidence, _obs, gaps, overall = _run_modules(out, core, INSPECT_MODULES["file"], context)
    raise typer.Exit(
        code=_render_run_result(out, f"Inspect: file {path}", findings, evidence, gaps, overall)
    )


@inspect_app.command(name="connection")
def inspect_connection(
    ctx: Context,
    address: str = typer.Argument(help="Address:port of the connection to investigate."),
) -> None:
    """Investigate a network connection.

    ## Examples

      macfk inspect connection 192.168.1.50:443
      macfk inspect connection 127.0.0.1:631 --json
      macfk inspect connection [::1]:5432 -w /tmp/conn.json

    ## Output

      Connection findings go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 3 command/run failed · 4 not found
    """
    out = _out(ctx)
    core = _core()
    context = {"scope": "inspect", "entity": "connection", "address": address}
    findings, evidence, _obs, gaps, overall = _run_modules(out, core, INSPECT_MODULES["connection"], context)
    raise typer.Exit(
        code=_render_run_result(out, f"Inspect: connection {address}", findings, evidence, gaps, overall)
    )


# --------------------------------------------------------------------------- monitor


monitor_app = Typer(help="Live monitoring (read-only).")
app.add_typer(monitor_app, name="monitor")


def _monitor_command(module_key: str, title: str) -> Any:
    def command(ctx: Context) -> None:
        out = _out(ctx)
        core = _core()
        context = {"scope": "monitor", "target": module_key}
        findings, evidence, _obs, gaps, overall = _run_modules(out, core, MONITOR_MODULES[module_key], context)
        out.header(f"Monitor: {title} (snapshot)")
        out.summary(
            "Read-only snapshot — this is not continuous monitoring.",
            TEXT_MUTED,
        )
        raise typer.Exit(
            code=_render_run_result(out, f"Monitor: {title}", findings, evidence, gaps, overall)
        )

    command.__name__ = module_key
    command.__doc__ = f"""Monitor {title} (read-only snapshot).

    ## Examples

      macfk monitor {module_key}
      macfk monitor {module_key} --json
      macfk monitor {module_key} -w /tmp/{module_key}-monitor.json

    ## Output

      Findings go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 3 command/run failed
    """
    return command


monitor_app.command(name="processes")(_monitor_command("processes", "processes"))
monitor_app.command(name="network")(_monitor_command("network", "network"))
monitor_app.command(name="filesystem")(_monitor_command("filesystem", "filesystem"))


# --------------------------------------------------------------------------- collect


collect_app = Typer(help="Incident-response artifact collection.")
app.add_typer(collect_app, name="collect")


def _collect_command(module_key: str, title: str, requires_case: bool) -> Any:
    def command(
        ctx: Context,
        case: str | None = Option(None, "--case", help="Case identifier to associate the collection with."),
    ) -> None:
        out = _out(ctx)
        core = _core()
        if requires_case and not case:
            _fail(out, f"--case is required for `macfk collect {module_key}`", code=EXIT_INVALID)
        context = {"scope": "collect", "target": module_key, "case": case}
        findings, evidence, _obs, gaps, overall = _run_modules(out, core, COLLECT_MODULES[module_key], context)
        out.header(f"Collect: {title}")
        if case:
            out.summary(f"case: {case}")
        raise typer.Exit(
            code=_render_run_result(out, f"Collect: {title}", findings, evidence, gaps, overall)
        )

    command.__name__ = module_key
    case_arg = " (--case required)" if requires_case else ""
    command.__doc__ = f"""Collect {title} artifacts{case_arg}.

    ## Examples

      macfk collect {module_key}{' --case CASE-001' if requires_case else ''}
      macfk collect {module_key}{' --case CASE-001' if requires_case else ''} --json
      macfk collect {module_key}{' --case CASE-001' if requires_case else ''} -w /tmp/collect.json

    ## Output

      Collected artifacts go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 2 invalid usage · 3 command/run failed
    """
    return command


collect_app.command(name="triage")(_collect_command("triage", "triage bundle", True))
collect_app.command(name="forensic")(_collect_command("forensic", "forensic collection", True))
collect_app.command(name="logs")(_collect_command("logs", "logs", False))


# --------------------------------------------------------------------------- findings


findings_app = Typer(invoke_without_command=True, help="Analyst alert queue.")
app.add_typer(findings_app, name="findings")


@findings_app.callback()
def findings_default(ctx: Context) -> None:
    """Bare `macfk findings` is an alias for `macfk findings list`."""
    if ctx.invoked_subcommand is not None:
        return
    out = _out(ctx)
    _deprecated(out, "macfk findings", "macfk findings list")
    _findings_list_render(out, _core(), None, None, None, None, None, 50)


def _findings_list_render(
    out: Renderer,
    core: Any,
    severity: str | None,
    status_filter: str | None,
    module: str | None,
    source: str | None,
    search: str | None,
    limit: int,
) -> None:
    rows = core.list_findings(module_id=module, status=status_filter, severity=severity, search=search)
    shown = rows if limit == 0 else rows[:limit]
    out.header("Findings")
    out.summary(f"{len(rows)} finding(s) — showing {len(shown)}")
    out.rows([_finding_row(f) for f in shown], FINDING_COLUMNS, title="Alert queue")
    raise typer.Exit(code=EXIT_SUCCESS)


@findings_app.command(name="list")
def findings_list(
    ctx: Context,
    severity: str | None = Option(None, "--severity", help="Filter by severity (INFO…CRITICAL)."),
    status_filter: str | None = Option(None, "--status", help="Investigation status (new, triaged, …)."),
    module: str | None = Option(None, "--module", help="Filter by module id."),
    source: str | None = Option(None, "--source", help="Filter by evidence source."),
    search: str | None = Option(None, "--search", help="Free-text search across findings."),
    limit: int = Option(50, "--limit", help="Max rows; 0 = all."),
) -> None:
    """List findings in the alert queue.

    ## Examples

      macfk findings list
      macfk findings list --severity HIGH --status new
      macfk findings list --module proc_hunter --search unsigned --json
      macfk findings list --limit 10 -w /tmp/findings.json

    ## Output

      Findings go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success
    """
    out = _out(ctx)
    _findings_list_render(out, _core(), severity, status_filter, module, source, search, limit)


@findings_app.command(name="show")
def findings_show(
    ctx: Context,
    finding_id: str = typer.Argument(help="Finding id to inspect."),
) -> None:
    """Show full detail for one finding, with evidence and related entities.

    ## Examples

      macfk findings show finding:abc123
      macfk findings show f1 --json
      macfk findings show f1 -w /tmp/finding.json

    ## Output

      Finding detail goes to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 4 not found
    """
    out = _out(ctx)
    core = _core()
    finding = core.get_finding(finding_id)
    if finding is None:
        _fail(out, f"unknown finding {finding_id!r}", code=EXIT_NOT_FOUND)
    data = _finding_row(finding)
    data["description"] = finding.description
    data["evidence_references"] = list(finding.evidence_references)
    out.mapping(data, title=f"Finding: {finding_id}")
    raise typer.Exit(code=EXIT_SUCCESS)


@findings_app.command(name="search")
def findings_search(
    ctx: Context,
    search: str = typer.Argument(help="Free-text search string."),
    limit: int = Option(50, "--limit", help="Max rows; 0 = all."),
) -> None:
    """Free-text search across findings.

    ## Examples

      macfk findings search unsigned
      macfk findings search kernel --severity CRITICAL --json
      macfk findings search launchd --limit 20

    ## Output

      Matching findings go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success
    """
    out = _out(ctx)
    core = _core()
    rows = core.list_findings(search=search)
    shown = rows if limit == 0 else rows[:limit]
    out.header("Findings search")
    out.summary(f"{len(rows)} match(es) — showing {len(shown)}")
    out.rows([_finding_row(f) for f in shown], FINDING_COLUMNS, title="Search results")
    raise typer.Exit(code=EXIT_SUCCESS)


# --------------------------------------------------------------------------- cases

_CASES: list[dict[str, Any]] = []
_CASE_SEQ = 0


cases_app = Typer(help="Investigation cases.")
app.add_typer(cases_app, name="cases")


@cases_app.command(name="create")
def cases_create(
    ctx: Context,
    title: str = typer.Argument(help="Case title."),
) -> None:
    """Create a new investigation case.

    ## Examples

      macfk cases create "Suspicious login activity"
      macfk cases create "LaunchAgent persistence" --json

    ## Output

      The new case goes to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success
    """
    out = _out(ctx)
    global _CASE_SEQ
    _CASE_SEQ += 1
    case_id = f"CASE-{_CASE_SEQ:03d}"
    case = {
        "id": case_id,
        "title": title,
        "status": "open",
        "created_at": datetime.now(UTC).isoformat(),
        "findings": [],
        "evidence": [],
    }
    _CASES.append(case)
    out.header("Case created")
    out.mapping(case, title=case_id)
    raise typer.Exit(code=EXIT_SUCCESS)


@cases_app.command(name="list")
def cases_list(ctx: Context) -> None:
    """List investigation cases.

    ## Examples

      macfk cases list
      macfk cases list --json
      macfk cases list -w /tmp/cases.json

    ## Output

      Cases go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success
    """
    out = _out(ctx)
    out.header("Cases")
    out.summary(f"{len(_CASES)} case(s)")
    out.rows(
        [{"id": c["id"], "title": c["title"], "status": c["status"], "created_at": c["created_at"]} for c in _CASES],
        [
            Column("id", "ID", width=12, style=severity_tone("info")),
            Column("title", "TITLE", width=40),
            Column("status", "STATUS", width=10, fmt=status, tone=status_tone),
            Column("created_at", "CREATED", width=24),
        ],
        title="Cases",
    )
    raise typer.Exit(code=EXIT_SUCCESS)


@cases_app.command(name="open")
def cases_open(
    ctx: Context,
    case_id: str = typer.Argument(help="Case id to open."),
) -> None:
    """Open a case for investigation.

    ## Examples

      macfk cases open CASE-001
      macfk cases open CASE-001 --json

    ## Output

      Case detail goes to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 4 not found
    """
    out = _out(ctx)
    case = next((c for c in _CASES if c["id"] == case_id), None)
    if case is None:
        _fail(out, f"unknown case {case_id!r}", code=EXIT_NOT_FOUND)
    out.header(f"Case opened: {case_id}")
    out.mapping(case, title=case_id)
    raise typer.Exit(code=EXIT_SUCCESS)


@cases_app.command(name="export")
def cases_export(
    ctx: Context,
    case_id: str = typer.Argument(help="Case id to export."),
) -> None:
    """Export case artifacts.

    ## Examples

      macfk cases export CASE-001
      macfk cases export CASE-001 --json -w /tmp/case-001.json

    ## Output

      Exported case data goes to stdout (or to -w). Progress and summaries go to stderr.

    ## Exit codes

      0 success · 4 not found
    """
    out = _out(ctx)
    case = next((c for c in _CASES if c["id"] == case_id), None)
    if case is None:
        _fail(out, f"unknown case {case_id!r}", code=EXIT_NOT_FOUND)
    payload = {"case": case, "exported_at": datetime.now(UTC).isoformat()}
    if out.config.fmt is OutputFormat.JSON:
        out.json(payload)
    else:
        out.mapping(payload, title=f"Case export: {case_id}")
    raise typer.Exit(code=EXIT_SUCCESS)


# --------------------------------------------------------------------------- report


report_app = Typer(invoke_without_command=True, help="Investigation reports.")
app.add_typer(report_app, name="report")

REPORT_TYPE_MAP = {
    "host": "system_posture",
    "security": "system_posture",
    "forensic": "forensic_collection",
    "incident": "incident",
}


@report_app.callback()
def report_default(ctx: Context) -> None:
    """Bare `macfk report` lists available report types."""
    if ctx.invoked_subcommand is not None:
        return
    out = _out(ctx)
    core = _core()
    out.header("Report types")
    out.summary(f"{len(core.report_types())} available")
    titles = getattr(core, "REPORT_TITLES", {})
    out.rows(
        [{"type": t, "title": titles.get(t, t)} for t in core.report_types()],
        [
            Column("type", "TYPE", width=24, style=severity_tone("info")),
            Column("title", "TITLE", width=48),
        ],
        title="Reports",
    )
    raise typer.Exit(code=EXIT_SUCCESS)


@report_app.command(name="host")
def report_host(
    ctx: Context,
    fmt: str | None = Option(None, "--format", help="Report format: html, json, jsonl, markdown, csv."),
) -> None:
    """Host posture report.

    ## Examples

      macfk report host
      macfk report host --format html -w /tmp/host.html
      macfk report host --json

    ## Output

      Report bytes go to stdout (or to -w). Progress and summaries go to stderr.

    ## Exit codes

      0 success
    """
    _report_generic(ctx, "host", "Host Posture Report", fmt)


@report_app.command(name="security")
def report_security(
    ctx: Context,
    fmt: str | None = Option(None, "--format", help="Report format: html, json, jsonl, markdown, csv."),
) -> None:
    """Security assessment report.

    ## Examples

      macfk report security
      macfk report security --format markdown -w /tmp/security.md
      macfk report security --json

    ## Output

      Report bytes go to stdout (or to -w). Progress and summaries go to stderr.

    ## Exit codes

      0 success
    """
    _report_generic(ctx, "security", "Security Assessment Report", fmt)


@report_app.command(name="incident")
def report_incident(
    ctx: Context,
    case_id: str = typer.Argument(help="Case id for the incident report."),
    fmt: str | None = Option(None, "--format", help="Report format: html, json, jsonl, markdown, csv."),
) -> None:
    """Incident report for a case.

    ## Examples

      macfk report incident CASE-001
      macfk report incident CASE-001 --format html -w /tmp/incident.html
      macfk report incident CASE-001 --json

    ## Output

      Report bytes go to stdout (or to -w). Progress and summaries go to stderr.

    ## Exit codes

      0 success · 4 not found
    """
    _report_generic(ctx, "incident", f"Incident Report: {case_id}", fmt, case_id=case_id)


@report_app.command(name="forensic")
def report_forensic(
    ctx: Context,
    case_id: str = typer.Argument(help="Case id for the forensic report."),
    fmt: str | None = Option(None, "--format", help="Report format: html, json, jsonl, markdown, csv."),
) -> None:
    """Forensic collection report for a case.

    ## Examples

      macfk report forensic CASE-001
      macfk report forensic CASE-001 --format json -w /tmp/forensic.json
      macfk report forensic CASE-001 --csv

    ## Output

      Report bytes go to stdout (or to -w). Progress and summaries go to stderr.

    ## Exit codes

      0 success · 4 not found
    """
    _report_generic(ctx, "forensic", f"Forensic Collection Report: {case_id}", fmt, case_id=case_id)


def _report_generic(
    ctx: Context,
    report_key: str,
    title: str,
    fmt: str | None,
    case_id: str | None = None,
) -> None:
    out = _out(ctx)
    core = _core()
    report_type = REPORT_TYPE_MAP.get(report_key, report_key)
    if report_type not in core.report_types():
        _fail(out, f"unknown report type {report_type!r}", code=EXIT_NOT_FOUND)
    payload = asyncio.run(core.build_report(report_type, title))
    text = payload.decode("utf-8", errors="replace")
    # A global -w/--write is already redirected by the Renderer.
    # Honour --format for text-based reports; build_report returns bytes already.
    if out.config.fmt is OutputFormat.JSON:
        try:
            out.json(json.loads(text))
        except (ValueError, TypeError):
            out.raw(text)
    else:
        out.raw(text)
    raise typer.Exit(code=EXIT_SUCCESS)


# --------------------------------------------------------------------------- tools


tools_app = Typer(help="Tool catalog (module capabilities).")
app.add_typer(tools_app, name="tools")


def _tools_list_render(
    out: Renderer,
    core: Any,
    category: str | None,
    verbose: bool,
) -> None:
    rows = _module_rows(core, verbose)
    if category:
        rows = [r for r in rows if r["category"] == category]
    if out.config.fmt is OutputFormat.JSON:
        out.json(rows)
        raise typer.Exit(code=EXIT_SUCCESS)
    if out.config.fmt is OutputFormat.JSONL:
        out.jsonl(rows)
        raise typer.Exit(code=EXIT_SUCCESS)
    out.header("Tools")
    out.summary(f"{len(rows)} tool(s)")
    out.rows(
        rows,
        _tool_columns(verbose),
        title="Tools",
    )
    raise typer.Exit(code=EXIT_SUCCESS)


@tools_app.command(name="list")
def tools_list(
    ctx: Context,
    category: str | None = Option(None, "--category", help="Filter by category."),
) -> None:
    """List all tools grouped by category.

    ## Examples

      macfk tools list
      macfk tools list --category Processes --json
      macfk tools list -w /tmp/tools.json

    ## Output

      Tools go to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success
    """
    out = _out(ctx)
    _tools_list_render(out, _core(), category, out.config.verbose)


@tools_app.command(name="info")
def tools_info(
    ctx: Context,
    tool_id: str = typer.Argument(help="Tool / module id to inspect."),
) -> None:
    """Show detail for one tool.

    ## Examples

      macfk tools info proc_hunter
      macfk tools info net_hunter --json
      macfk tools info hardening_audit -w /tmp/tool.json

    ## Output

      Tool detail goes to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 4 not found
    """
    out = _out(ctx)
    core = _core()
    view = core.get_module(tool_id)
    if view is None:
        _fail(out, f"unknown tool {tool_id!r}", code=EXIT_NOT_FOUND)
    data = {
        "module": view.module_id,
        "name": view.name,
        "category": MODULE_CATEGORY.get(view.module_id, "Other"),
        "version": view.version,
        "description": view.description,
        "status": view.status,
        "healthy": view.healthy,
        "can_launch": view.can_launch,
        "permissions_missing": list(view.permissions_missing or []),
        "dependencies": list(view.dependencies or []),
        "last_execution": view.last_execution,
        "output_summary": view.output_summary,
    }
    out.mapping(data, title=f"Tool: {tool_id}")
    raise typer.Exit(code=EXIT_SUCCESS)


@tools_app.command(name="doctor")
def tools_doctor(ctx: Context) -> None:
    """Health check: modules, database, permissions.

    ## Examples

      macfk tools doctor
      macfk tools doctor --json
      macfk tools doctor -w /tmp/doctor.json

    ## Output

      Health status goes to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 1 unhealthy
    """
    out = _out(ctx)
    core = _core()
    health = dict(core.health())
    permissions = core.permission_snapshot()
    modules = _module_rows(core, out.config.verbose)
    healthy = health.get("healthy", 0)
    total = len(health.get("ids", [])) or len(modules)
    unhealthy = total - healthy

    if out.config.fmt is OutputFormat.JSON:
        out.json(
            {
                "health": health,
                "permissions": permissions,
                "modules": modules,
                "healthy": healthy,
                "total": total,
                "unhealthy": unhealthy,
            }
        )
        return EXIT_SUCCESS if unhealthy == 0 else EXIT_ERROR
    if out.config.fmt is OutputFormat.JSONL:
        out.jsonl(
            [
                {
                    "health": health,
                    "permissions": permissions,
                    "modules": modules,
                    "healthy": healthy,
                    "total": total,
                    "unhealthy": unhealthy,
                }
            ]
        )
        return EXIT_SUCCESS if unhealthy == 0 else EXIT_ERROR

    out.header("MacSOC health")
    out.summary(f"modules: {healthy}/{total} healthy", severity_tone("info") if unhealthy == 0 else severity_tone("high"))
    out.summary(f"database: {health.get('database', {}).get('integrity', 'unknown') if isinstance(health.get('database'), dict) else health.get('database', 'unknown')}")
    out.blank()
    out.header("Permissions")
    out.rows(
        [{"permission": k, "granted": v} for k, v in permissions.items()],
        [
            Column("permission", "PERMISSION", width=30),
            Column("granted", "STATUS", width=12, fmt=yes_no, tone=yes_no_tone),
        ],
        title="Permissions",
    )
    out.blank()
    out.header("Modules")
    out.rows(
        modules,
        [
            Column("module", "MODULE", width=24, style=severity_tone("info")),
            Column("healthy", "HEALTH", width=10, fmt=yes_no, tone=yes_no_tone),
            Column("issues", "ISSUES", width=56),
        ],
        title="Modules",
    )
    raise typer.Exit(code=EXIT_SUCCESS if unhealthy == 0 else EXIT_ERROR)


# --------------------------------------------------------------------------- backwards-compat aliases


@app.command(name="modules")
def modules_alias(ctx: Context) -> None:
    """Deprecated alias for `macfk tools list`."""
    out = _out(ctx)
    _deprecated(out, "macfk modules", "macfk tools list")
    _tools_list_render(out, _core(), None, out.config.verbose)


@app.command(name="list")
def list_alias(ctx: Context) -> None:
    """Deprecated alias for `macfk tools list`."""
    out = _out(ctx)
    _deprecated(out, "macfk list", "macfk tools list")
    _tools_list_render(out, _core(), None, out.config.verbose)


def _run_module_full(
    out: Renderer,
    core: Any,
    module_id: str,
    context: dict[str, Any],
    options: dict[str, Any] | None = None,
) -> tuple[Any | None, str]:
    """Run one module and return its complete ModuleResult (or None on failure)."""
    show_progress = not out.config.is_machine and not out.config.quiet
    with module_progress(module_id, enabled=show_progress):
        try:
            result = asyncio.run(
                core.run_module(
                    module_id, context=dict(context), options=options or {}
                )
            )
        except Exception as exc:  # module failure must not crash the CLI
            out.error(f"module {module_id}: {exc}")
            return None, "error"
    status = _scalar(result.status)
    if status == "FAILED" or status == "error":
        overall = "failed"
    elif status == "PARTIAL":
        overall = "partial"
    else:
        overall = "success"
    return result, overall


def _write_json_atomic(path: str, payload: Any) -> None:
    """Write ``payload`` as raw JSON (no styling), atomically.

    Deterministic (sorted keys) so downstream tools get stable, diff-friendly
    output and never observe a partially written document.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(
            json.dumps(
                payload,
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        tmp.replace(target)  # atomic on the same filesystem
    finally:
        if tmp.exists():
            tmp.unlink()


def _write_run_result_json(path: str, result: Any, overall: str) -> None:
    """Write the *whole* module result as raw JSON (no styling).

    The document is a direct ``ModuleResult.model_dump(mode="json")``, so its
    schema is identical for every module and stays in sync with the shared
    contract: metadata, status, findings, evidence, observations, collection
    gaps, warnings, errors, and statistics are all included in full. ``overall``
    is the CLI's normalized status, uppercased to match ``status``.
    """
    payload = (
        result.model_dump(mode="json")
        if hasattr(result, "model_dump")
        else dict(result)
    )
    payload["overall"] = overall.upper()
    _write_json_atomic(path, payload)


def _take_write_path(ctx: Context) -> str | None:
    """Consume a global ``-w``/``--write`` path from the output config.

    ``MacfkGroup`` strips global flags from argv before Typer dispatches the
    command, so ``run`` must read the path from ``ctx.obj`` rather than declare
    its own option. The config is cleared so the Renderer does not also redirect
    the human output to the same file.
    """
    obj = _obj(ctx)
    if isinstance(obj, OutputConfig) and obj.output:
        path = obj.output
        obj.output = None
        return path
    return None


@app.command(name="run")
def run_module(
    ctx: Context,
    module_id: str = typer.Argument(help="Module id to run."),
    target: str | None = typer.Argument(
        None,
        help="Optional target for modules that need one. For honeypot, the "
        "file or directory to watch in realtime.",
    ),
) -> None:
    """Run a single module (read-only).

    ## Examples

      macfk run net_hunter
      macfk run net_hunter -w /tmp/net_hunter.json
      sudo macfk run honeypot /path/to/honeyfile -w /tmp/honey-alarms.jsonl

    For every module except ``honeypot``, `-w`/`--write` writes the whole
    result (findings, evidence, observations, gaps, warnings, errors,
    statistics) as raw JSON to a file. ``honeypot`` is the exception: its
    only durable output is the realtime alarm log, so `-w` names that log
    instead of a ModuleResult export. The human-friendly table is still shown
    on stdout.
    """
    write_path = _take_write_path(ctx)
    out = _out(ctx)
    core = _core()
    context = {"scope": "run", "module": module_id}
    options = {"target_path": target} if target else None
    honeypot_log = write_path if write_path and module_id == "honeypot" else None
    if honeypot_log:
        # `-w` is the alarm store for honeypot, not a JSON result export.
        options = dict(options or {})
        options["watch"] = {"alarm_log": honeypot_log}
        out.summary(f"honeypot alarms → {honeypot_log}")
    result, overall = _run_module_full(out, core, module_id, context, options)
    if result is None:
        raise typer.Exit(code=EXIT_RUN_FAILED)
    if module_id == "honeypot":
        # A quiet honeypot is ambiguous without these numbers: did it see no
        # access, or did fs_usage exit early? Show both on stderr.
        stats = dict(getattr(result, "statistics", {}) or {})
        out.summary(
            "watch: "
            f"source={stats.get('event_source', 'fs_usage')} "
            f"alarms={stats.get('alarms_written', 0)} "
            f"events={stats.get('access_events', 0)} "
            f"stop={stats.get('watch_stop_reason', '?')} "
            f"lines={stats.get('fs_usage_lines_seen', 0)} "
            f"parsed={stats.get('fs_usage_lines_parsed', 0)} "
            f"path={stats.get('fs_usage_lines_path_match', 0)} "
            f"op={stats.get('fs_usage_lines_op_match', 0)} "
            f"excl={stats.get('fs_usage_lines_excluded', 0)} "
            f"dedup={stats.get('alarms_deduplicated', 0)} "
            f"unparsed={stats.get('fs_usage_lines_unparsed', 0)} "
            f"log={stats.get('alarm_log', '-')}"
        )
        if not stats.get("alarms_written", 0):
            # A quiet watch is ambiguous. Show a bounded sample of the lines
            # that could plausibly concern the decoy so one run is diagnostic.
            sample = list(stats.get("fs_usage_raw_sample") or [])[:5]
            if sample:
                out.summary("fs_usage raw sample (up to 5 lines):")
                for line in sample:
                    out.summary(f"  {line[:300]}")
    if write_path and not honeypot_log:
        _write_run_result_json(write_path, result, overall)
    raise typer.Exit(
        code=_render_run_result(
            out,
            f"Run: {module_id}",
            result.findings,
            result.evidence,
            result.collection_gaps,
            overall,
        )
    )


@app.command(name="reports")
def reports_alias(ctx: Context) -> None:
    """Deprecated alias for `macfk report`."""
    out = _out(ctx)
    _deprecated(out, "macfk reports", "macfk report")
    report_default(ctx)


@app.command(name="doctor")
def doctor_alias(ctx: Context) -> None:
    """Deprecated alias for `macfk tools doctor`."""
    out = _out(ctx)
    _deprecated(out, "macfk doctor", "macfk tools doctor")
    tools_doctor(ctx)


@app.command(name="validate")
def validate_alias(ctx: Context) -> None:
    """Deprecated alias for `macfk tools doctor` (subset)."""
    out = _out(ctx)
    _deprecated(out, "macfk validate", "macfk tools doctor")
    tools_doctor(ctx)


# --------------------------------------------------------------------------- config


@app.command()
def config(ctx: Context) -> None:
    """Show effective paths and palette (no secrets).

    ## Examples

      macfk config
      macfk config --json
      macfk config -w /tmp/config.json

    ## Output

      Configuration goes to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success
    """
    out = _out(ctx)
    data = {
        "version": __version__,
        "modules_dir": DEFAULT_MODULES_DIR,
        "default_db": DEFAULT_DB,
        "palette": {
            "background": "#0f0d0a",
            "panel": "#1c1810",
            "accent": "#ffb454",
            "success": "#b6ff5c",
            "error": "#ff5c7a",
            "muted": "#cdbb95",
        },
    }
    if out.config.fmt is OutputFormat.JSON:
        out.json(data)
        return
    out.header("Configuration")
    out.mapping(data, title="Configuration")
    raise typer.Exit(code=EXIT_SUCCESS)


# --------------------------------------------------------------------------- analyse


@app.command(name="analyse")
def analyse(
    ctx: Context,
    file: str = typer.Argument(help="Exported module-result JSON file to analyse."),
) -> None:
    """Analyse an exported module-result JSON file.

    Reads the complete export written by ``macfk run <id> -w <file>`` and
    produces a risk summary, severity breakdown, ranked findings, and rule
    grouping. Nothing is collected from the live system.

    ## Examples

      macfk analyse /tmp/net_hunter.json
      macfk analyse /tmp/net_hunter.json --json
      macfk analyse /tmp/net_hunter.json -w /tmp/analysis.json

    ## Output

      Analysis goes to stdout. Progress and summaries go to stderr.

    ## Exit codes

      0 success · 2 invalid input
    """
    write_path = _take_write_path(ctx)
    out = _out(ctx)

    path = Path(file)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        _fail(out, f"cannot read {file}: {exc}", code=EXIT_INVALID)
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        _fail(out, f"not valid JSON: {file}: {exc}", code=EXIT_INVALID)
    if not isinstance(payload, dict) or "findings" not in payload:
        _fail(out, f"not a macfk module-result export: {file}", code=EXIT_INVALID)

    analysis = analyse_export(
        payload,
        source_file=str(path),
        analysed_at=datetime.now(UTC).isoformat(),
    )
    if write_path:
        _write_json_atomic(write_path, analysis)

    if out.config.fmt is OutputFormat.JSON:
        out.json(analysis)
        raise typer.Exit(code=EXIT_SUCCESS)

    out.header(f"Analysis: {path.name}")
    assessment = analysis["assessment"]
    out.summary(
        f"{assessment['priority']} priority ({assessment['score']}/100) — "
        + "; ".join(assessment["reasons"]),
        severity_tone(assessment["priority"].lower())
        if assessment["priority"] != "NONE"
        else TEXT_MUTED,
    )

    # Findings: the recorded facts, ranked. No advice, no triage queue.
    # Column set follows the available screen width so tables stay readable.
    width = out.width
    roomy = width >= 140
    medium = width >= 80
    module_id = str((analysis.get("source") or {}).get("module_id") or "")
    if analysis["findings"]:
        out.rows(
            [
                {
                    "severity": _scalar(f.get("severity")),
                    "rule": f.get("rule_id") or "—",
                    "title": f.get("title") or "—",
                    "detail": " ".join(
                        str(f.get("description") or f.get("explanation") or "").split()
                    )
                    or "—",
                    "observations": len(f.get("related_observations") or []),
                    "seen": _short_timestamp(f.get("first_seen")),
                    "evidence": ", ".join(
                        _short_evidence(ref, module_id)
                        for ref in (f.get("evidence_references") or [])
                    )
                    or "—",
                }
                for f in analysis["findings"]
            ],
            [
                Column("severity", "SEV", width=10, style=severity_tone("info")),
                Column("rule", "RULE", width=18, wrap_at=True, style=severity_tone("info")),
                Column("title", "FINDING", width=32),
                *([Column("detail", "DETAIL", width=72)] if roomy else []),
                Column("observations", "OBS", width=7),
                Column("seen", "SEEN", width=20),
                *([Column("evidence", "EVIDENCE", width=44)] if medium else []),
            ],
            title="Findings",
            wrap=True,
        )

    # Supporting evidence: the actual observations behind the findings.
    evidence_rows: list[dict[str, Any]] = []
    for finding in analysis["findings"]:
        for obs in finding["supporting_observations"]:
            actor = obs.get("process_name") or obs.get("user")
            if obs.get("pid") is not None:
                actor = f"{actor} ({obs['pid']})" if actor else f"PID {obs['pid']}"
            detail = (
                obs.get("message")
                or obs.get("path")
                or obs.get("event_type")
                or "—"
            )
            evidence_rows.append(
                {
                    "finding": str(
                        finding.get("rule_id") or finding.get("title") or "—"
                    ),
                    "kind": obs.get("event_type") or obs.get("kind"),
                    "identifier": _compact_identifier(obs.get("object_identifier")),
                    "actor": actor or "—",
                    "detail": " ".join(str(detail).split()),
                    "signed": "signed" if obs.get("signed") is True else ("UNSIGNED" if obs.get("signed") is False else ""),
                    "sha256": str(obs.get("sha256")) if obs.get("sha256") else "",
                    "evidence": _short_evidence(
                        obs.get("evidence_reference"), module_id
                    )
                    or "—",
                }
            )
    if evidence_rows:
        columns = [
            Column(
                "finding", "RULE", width=18, wrap_at=True, style=severity_tone("info")
            ),
            Column("kind", "TYPE", width=18),
            *([Column("identifier", "IDENTIFIER", width=30)] if roomy else []),
            Column("actor", "PROCESS / USER", width=26),
            Column("detail", "DETAIL", width=72),
            *([Column("evidence", "EVIDENCE", width=44)] if medium else []),
        ]
        # Signature/hash columns only make sense for binary/file evidence;
        # omit them when no row carries those facts (e.g. log events).
        if any(r["signed"] or r["sha256"] for r in evidence_rows):
            columns += [
                Column("signed", "SIGNED", width=10),
                Column("sha256", "SHA-256", width=14),
            ]
        out.rows(evidence_rows, columns, title="Supporting evidence", wrap=True)

    # Reusable pivots for follow-up hunting.
    entity_rows = [
        {
            "category": category,
            "count": data["count"],
            "sample": ", ".join(_entity_sample(item) for item in data["items"][:3])
            + (" …" if data["truncated"] else ""),
        }
        for category, data in analysis["entities"].items()
        if data["count"]
    ]
    if entity_rows:
        out.rows(
            entity_rows,
            [
                Column("category", "PIVOT TYPE", width=18, style=severity_tone("info")),
                Column("count", "COUNT", width=8),
                Column("sample", "SAMPLE VALUES", width=48),
            ],
            title="Key entities (pivots)",
            wrap=True,
        )

    # Chronology.
    timeline = analysis["timeline"]
    if timeline["events"]:
        out.rows(
            [
                {
                    "time": _short_timestamp(event.get("timestamp")),
                    "actor": event.get("actor") or event.get("severity") or "—",
                    "detail": " ".join(
                        str(
                            event.get("detail")
                            or event.get("title")
                            or event.get("rule_id")
                            or "—"
                        ).split()
                    ),
                }
                for event in timeline["events"][:50]
            ],
            [
                Column("time", "TIMESTAMP", width=30),
                *([Column("actor", "ACTOR / SEV", width=22)] if medium else []),
                Column("detail", "EVENT", width=72),
            ],
            title=f"Timeline ({timeline['count']} event(s)"
            + (", first 50 shown" if timeline["truncated"] else "")
            + ")",
            wrap=True,
        )

    # Collection coverage — what the analyst must not over-interpret.
    coverage = analysis["coverage"]
    out.summary(
        f"Coverage: {'complete' if coverage['complete'] else 'INCOMPLETE'} — "
        f"{coverage['statistics'] and len(coverage['statistics']) or 0} statistic group(s), "
        f"{len(coverage['collection_gaps'])} gap(s), {len(coverage['errors'])} error(s)",
        TEXT_MUTED if coverage["complete"] else severity_tone("high"),
    )
    if coverage["statistics"]:
        out.rows(
            [
                {
                    "name": key,
                    "value": ", ".join(str(v) for v in value)
                    if isinstance(value, list)
                    else str(value),
                }
                for key, value in coverage["statistics"].items()
            ],
            [
                Column("name", "STATISTIC", width=26, style=severity_tone("info")),
                Column("value", "VALUE", width=72),
            ],
            title="Collection statistics",
            wrap=True,
        )
    if coverage["collection_gaps"]:
        out.rows(
            [_gap_dict_row(g) for g in coverage["collection_gaps"]],
            GAPS_COLUMNS,
            title="Collection gaps",
            wrap=True,
        )
    for warning in coverage["warnings"]:
        out.warning(warning)
    for error in coverage["errors"]:
        out.error(error)
    out.summary(coverage["interpretation"], TEXT_MUTED)

    raise typer.Exit(code=EXIT_SUCCESS)


# --------------------------------------------------------------------------- diff


MAX_DIFF_BYTES = 64 * 1024 * 1024


def _load_diff_document(path: str, label: str, out: Renderer) -> dict[str, Any]:
    """Read and validate one exported module-result document."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        _fail(out, f"cannot read {label} run ({path}): {exc}", code=EXIT_INVALID)
    if len(text.encode("utf-8")) > MAX_DIFF_BYTES:
        _fail(out, f"{label} run is too large to diff safely: {path}", code=EXIT_INVALID)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        _fail(out, f"{label} run is not valid JSON ({path}): {exc}", code=EXIT_INVALID)
    if not isinstance(payload, dict):
        _fail(out, f"{label} run must be a JSON object: {path}", code=EXIT_INVALID)
    if not any(
        key in payload
        for key in ("observations", "findings", "statistics", "module_id")
    ):
        _fail(
            out,
            f"{label} run is not a macfk module-result export: {path}",
            code=EXIT_INVALID,
        )
    return payload


def _diff_asset_detail(observation: dict[str, Any]) -> str:
    """Readable one-line asset summary built from collected attributes."""
    attributes = observation.get("attributes") or {}
    raw = attributes.get("raw_attributes") or {}
    preferred = (
        "name", "pid", "user", "path", "address", "port", "state", "connected",
        "external", "mount_point", "volume_uuid", "vendor_id", "product_id",
        "serial_number", "device_type", "rule_id",
    )
    parts: list[str] = []
    for key in preferred:
        value = attributes.get(key)
        if value is None:
            value = raw.get(key)
        if value is not None and not isinstance(value, (dict, list)):
            parts.append(f"{key}={_scalar(value)}")
    if not parts:
        parts = [
            f"{key}={_scalar(value)}"
            for key, value in list(attributes.items())
            if not isinstance(value, (dict, list)) and key != "raw_attributes"
        ][:3]
    return short(", ".join(parts), 88) if parts else "—"


def _diff_finding_assets(finding: dict[str, Any]) -> str:
    refs = finding.get("assets") or finding.get("related_observations") or []
    return ", ".join(short(str(ref), 24) for ref in refs[:3]) or "—"


@app.command(name="diff")
def diff(
    ctx: Context,
    old: str = typer.Argument(help="Earlier module-result JSON export."),
    new: str = typer.Argument(help="Later module-result JSON export."),
) -> None:
    """Show what changed between two saved module-result snapshots.

    Compares assets by identifier (never by UUID or timestamp), then reports
    new, removed, and changed assets and findings, an analyst intel summary with
    pivots, and coverage/health changes. Nothing is collected from the host and
    neither input file is modified.

    ## Examples

      macfk run net_hunter -w /tmp/net-001.json
      macfk run net_hunter -w /tmp/net-002.json
      macfk diff /tmp/net-001.json /tmp/net-002.json
      macfk diff /tmp/old.json /tmp/new.json --json
      macfk diff /tmp/old.json /tmp/new.json -w /tmp/changes.json

    ## Output

    Human tables go to stdout; the headline and notes go to stderr. ``--json``
    emits one structured document on stdout, safe to pipe into ``jq``.

    ## Exit codes

      0 success (including snapshots with differences) · 2 invalid input
    """
    write_path = _take_write_path(ctx)
    out = _out(ctx)
    before = _load_diff_document(old, "old", out)
    after = _load_diff_document(new, "new", out)
    result = diff_exports(before, after, old_source=old, new_source=new)

    if write_path:
        _write_json_atomic(write_path, result)
    if out.config.fmt is OutputFormat.JSON:
        out.json(result)
        raise typer.Exit(code=EXIT_SUCCESS)

    out.header(f"Diff: {Path(old).name} → {Path(new).name}")
    out.summary(result["summary"]["headline"])
    summary = result["summary"]
    if summary["unchanged"]:
        out.summary(
            "No asset, finding, or coverage changes detected — UUID/timestamp "
            "differences are ignored.",
            PHOSPHOR,
        )
        for note in result["notes"]:
            out.summary(note, TEXT_MUTED)
        raise typer.Exit(code=EXIT_SUCCESS)

    status = result["status"]
    out.summary(
        f"Run status: {_scalar(status['old'] or '—')} → {_scalar(status['new'] or '—')}",
        AMBER if status["new"] != status["old"] else TEXT_MUTED,
    )

    asset_rows: list[dict[str, Any]] = []
    for kind, marker in (("added", "+ NEW"), ("removed", "− GONE")):
        for observation in result["observations"][kind]:
            asset_rows.append({
                "change": marker,
                "asset": _scalar(observation.get("object_identifier") or "—"),
                "type": _scalar(observation.get("object_type") or "—"),
                "intel": _diff_asset_detail(observation),
            })
    if asset_rows:
        out.rows(
            asset_rows,
            [
                Column("change", "CHANGE", width=9, style=severity_tone("info")),
                Column("asset", "ASSET", width=40, wrap_at=True),
                Column("type", "TYPE", width=22),
                Column("intel", "ASSET DETAILS / INTEL", width=62),
            ],
            title="Assets added / removed",
            wrap=True,
        )

    changed_rows = [
        {
            "asset": _scalar(
                (entry["new"] or entry["old"]).get("object_identifier") or entry["key"]
            ),
            "type": _scalar((entry["new"] or entry["old"]).get("object_type") or "—"),
            "fields": len(entry["changes"]),
            "intel": entry["description"],
        }
        for entry in result["observations"]["changed"]
    ]
    if changed_rows:
        out.rows(
            changed_rows,
            [
                Column("asset", "ASSET", width=40, wrap_at=True),
                Column("type", "TYPE", width=22),
                Column("fields", "FIELDS", width=8),
                Column("intel", "WHAT CHANGED (AND WHY IT MATTERS)", width=70),
            ],
            title="Changed assets",
            wrap=True,
        )

    finding_rows: list[dict[str, Any]] = []
    for kind, marker in (
        ("added", "OPENED"), ("changed", "CHANGED"), ("removed", "CLOSED"),
    ):
        for finding in result["findings"][kind]:
            # `changed` entries wrap the before/after documents; the others
            # are the documents themselves.
            actual = (
                (finding.get("new") or finding.get("old") or {})
                if kind == "changed" else finding
            )
            intel = (
                finding.get("description") if kind == "changed"
                else (actual.get("explanation") or actual.get("description"))
            )
            finding_rows.append({
                "change": marker,
                "rule": _scalar(actual.get("rule_id") or "—"),
                "severity": _scalar(actual.get("severity") or "—"),
                "title": _scalar(actual.get("title") or "—"),
                "assets": _diff_finding_assets(actual),
                "intel": short(" ".join(str(intel or "").split()), 160),
            })
    if finding_rows:
        out.rows(
            finding_rows,
            [
                Column("change", "CHANGE", width=11),
                Column("rule", "RULE", width=24, wrap_at=True),
                Column("severity", "SEV", width=9, style=severity_tone("info")),
                Column("title", "FINDING", width=34),
                Column("assets", "RELATED ASSETS", width=32),
                Column("intel", "INTEL", width=72),
            ],
            title="Findings — opened / changed / closed",
            wrap=True,
        )

    pivot_rows = [
        {
            "type": category,
            "new": data["added"]["count"],
            "gone": data["removed"]["count"],
            "changed": data["changed"]["count"],
            "samples": ", ".join(
                (data["added"]["items"] + data["changed"]["items"]
                 + data["removed"]["items"])[:3]
            ),
        }
        for category, data in result["pivots"].items()
    ]
    if pivot_rows:
        out.rows(
            pivot_rows,
            [
                Column("type", "PIVOT TYPE", width=18, style=severity_tone("info")),
                Column("new", "NEW", width=8),
                Column("gone", "GONE", width=8),
                Column("changed", "CHANGED", width=10),
                Column("samples", "SAMPLE ASSETS FOR FOLLOW-UP", width=60),
            ],
            title="Key assets / pivots",
            wrap=True,
        )

    if result["followups"]:
        out.rows(
            [
                {"n": index, "action": action}
                for index, action in enumerate(result["followups"], start=1)
            ],
            [
                Column("n", "#", width=5),
                Column("action", "RECOMMENDED ANALYST FOLLOW-UP", width=96),
            ],
            title="What to do next",
            wrap=True,
        )

    coverage_rows: list[dict[str, Any]] = []
    for entry in result["statistics"]:
        coverage_rows.append({
            "kind": "statistic",
            "item": _scalar(entry["name"]),
            "detail": (
                f"{_scalar(entry['old'])} → {_scalar(entry['new'])}"
                + (f" (delta {entry['delta']:+g})" if "delta" in entry else "")
            ),
        })
    for kind, marker in (("added", "gap opened"), ("removed", "gap closed")):
        for gap in result["collection_gaps"][kind]:
            coverage_rows.append({
                "kind": marker,
                "item": _scalar(gap.get("resource") or "—"),
                "detail": _scalar(gap.get("reason") or "—"),
            })
    for section in ("errors", "warnings"):
        for kind, marker in (("added", f"{section} added"), ("removed", f"{section} cleared")):
            for item in result[section][kind]:
                coverage_rows.append({
                    "kind": marker, "item": _scalar(item), "detail": "—",
                })
    if coverage_rows:
        out.rows(
            coverage_rows,
            [
                Column("kind", "CHANGE", width=16),
                Column("item", "ITEM", width=34),
                Column("detail", "DETAIL / IMPACT ON COVERAGE", width=78),
            ],
            title="Coverage and health changes",
            wrap=True,
        )

    for note in result["notes"]:
        out.summary(note, TEXT_MUTED)
    raise typer.Exit(code=EXIT_SUCCESS)


# --------------------------------------------------------------------------- entry point


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"macfk {__version__}")
        raise typer.Exit(code=EXIT_SUCCESS)


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: Context,
    version: bool = Option(
        False, "--version", callback=_version_callback, is_eager=True
    ),
) -> None:
    """Bare ``macfk`` shows help.

    Global output flags are intercepted by :class:`MacfkGroup` so they work
    before *or* after the subcommand; the parsed :class:`OutputConfig` lives on
    ``ctx.obj``.
    """
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit(code=EXIT_SUCCESS)


def main() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    main()
