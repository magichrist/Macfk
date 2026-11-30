"""Tests for PersistenceHunter collectors. Synthetic fixtures only."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from persistence_hunter import collector
from persistence_hunter.collector import _safe_cache_key, collect
from persistence_hunter.models import PersistenceOutcome

from core.execution.subprocess_runner import SubprocessResult

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------ plist parsing


def test_read_plist_valid():
    plist = collector._read_plist(
        FIXTURES / "plists" / "system" / "com.apple.sysd.plist"
    )
    assert plist is not None
    assert plist["Label"] == "com.apple.sysd"


def test_read_plist_malformed(tmp_path):
    bad = tmp_path / "bad.plist"
    bad.write_text(
        "<plist><dict><key>Label</key><string>oops</plist>", encoding="utf-8"
    )
    assert collector._read_plist(bad) is None


def test_read_plist_not_a_dict(tmp_path):
    bad = tmp_path / "array.plist"
    bad.write_bytes(b'<?xml version="1.0"?><plist version="1.0"><array/></plist>')
    assert collector._read_plist(bad) is None


# ------------------------------------------------------------------ domain classification


@pytest.mark.parametrize(
    "path,expected",
    [
        ("/Library/LaunchDaemons/com.apple.x.plist", "system"),
        ("/System/Library/LaunchDaemons/com.apple.x.plist", "system"),
        ("/System/Library/LaunchAgents/com.apple.x.plist", "gui"),
        ("/Library/LaunchAgents/com.example.x.plist", "gui"),
        ("/somewhere/else/com.example.x.plist", "other"),
    ],
)
def test_domain_for_path(path, expected):
    assert collector._domain_for_path(Path(path)) == expected


def test_bare_launchd_executable_name_is_resolved() -> None:
    """Bare ProgramArguments names are PATH lookups, not missing binaries."""
    assert collector._resolve_launchd_executable("sudo") == "/usr/bin/sudo"
    assert collector._resolve_launchd_executable("rpcsvchost") == "/usr/libexec/rpcsvchost"
    assert collector._resolve_launchd_executable("no_such_binary_xyz") == "no_such_binary_xyz"
    assert collector._resolve_launchd_executable("/tmp/agent") == "/tmp/agent"


def test_domain_for_path_user_domain(monkeypatch):
    monkeypatch.setattr(collector, "HOME", Path("/Users/alice"))
    assert (
        collector._domain_for_path(
            Path("/Users/alice/Library/LaunchAgents/com.example.x.plist")
        )
        == "user"
    )


# ------------------------------------------------------------------ executable extraction


def test_extract_executable_program_arguments():
    path, args = collector._extract_executable(
        {"ProgramArguments": ["/usr/bin/foo", "--bar", "--baz"]}
    )
    assert path == "/usr/bin/foo"
    assert args == ["--bar", "--baz"]


def test_extract_executable_program_fallback():
    path, args = collector._extract_executable({"Program": "/usr/libexec/foodd"})
    assert path == "/usr/libexec/foodd"
    assert args == []


def test_extract_executable_none():
    assert collector._extract_executable({}) == (None, [])
    assert collector._extract_executable({"ProgramArguments": []}) == (None, [])


# ------------------------------------------------------------------ code-signing parsing


def test_parse_codesign_output_apple_signed():
    text = (FIXTURES / "codesign" / "__usr__libexec__sysd.txt").read_text(
        encoding="utf-8"
    )
    info = collector._parse_codesign_output(text, "/usr/libexec/sysd")
    assert info.signed is True
    assert info.status == "signed"
    assert info.signer == "apple"
    assert info.team_id is None
    assert "Apple Mac OS Application Signing" in info.authorities


def test_parse_codesign_output_unsigned_exit_code():
    text = (
        FIXTURES / "codesign" / "__tmp__evil.app__Contents__MacOS__evil.txt"
    ).read_text(encoding="utf-8")
    info = collector._parse_codesign_output(text, "/tmp/evil.app/Contents/MacOS/evil")
    assert info.signed is False
    assert info.status == "unsigned"
    assert info.error == "codesign exit 1"


def test_parse_codesign_output_ad_hoc():
    text = (FIXTURES / "codesign" / "__Users__alice__bin__adhoc-tool.txt").read_text(
        encoding="utf-8"
    )
    info = collector._parse_codesign_output(text, "/Users/alice/bin/adhoc-tool")
    assert info.signed is True
    assert info.status == "signed"
    assert info.signer == "ad_hoc"


# ------------------------------------------------------------------ spctl parsing


def test_parse_spctl_output_accepted():
    text = (FIXTURES / "spctl" / "__usr__libexec__sysd.txt").read_text(encoding="utf-8")
    assert collector._parse_spctl_output(text) is True


def test_parse_spctl_output_rejected():
    text = (
        FIXTURES / "spctl" / "__tmp__evil.app__Contents__MacOS__evil.txt"
    ).read_text(encoding="utf-8")
    assert collector._parse_spctl_output(text) is False


# ------------------------------------------------------------------ cron parsing


def test_parse_cron_commands():
    commands = collector._parse_cron_commands(
        "* * * * * root /usr/libexec/periodic\n0 2 * * * /usr/local/bin/backup.sh\n"
    )
    assert len(commands) == 2
    assert commands[0]["executable_path"] == "/usr/libexec/periodic"
    assert commands[0]["args"] == []
    assert commands[1]["executable_path"] == "/usr/local/bin/backup.sh"


def test_parse_cron_commands_skips_comments_and_shortcuts():
    commands = collector._parse_cron_commands(
        "# comment\n@daily /usr/bin/periodic\nSHELL=/bin/zsh\n"
    )
    # Environment assignments are not commands; they carry no executable path.
    assert len(commands) == 1
    assert commands[0]["executable_path"] is None


# ------------------------------------------------------------------ launchctl parsing


def test_parse_launchctl_list():
    text = (FIXTURES / "launchctl_list.txt").read_text(encoding="utf-8")
    jobs = collector._parse_launchctl_list(text)
    assert jobs["com.apple.sysd"] == {"pid": "123", "status": "0"}
    assert jobs["com.example.temp"] == {"pid": None, "status": "32"}


# ------------------------------------------------------------------ safe cache key


def test_safe_cache_key():
    assert _safe_cache_key("/usr/libexec/sysd") == "__usr__libexec__sysd"
    assert _safe_cache_key("/tmp/evil.app/Contents/MacOS/evil") == (
        "__tmp__evil.app__Contents__MacOS__evil"
    )
    assert _safe_cache_key("/Users/alice/bin/adhoc-tool") == (
        "__Users__alice__bin__adhoc-tool"
    )


# ------------------------------------------------------------------ full fixture-driven collection


def test_collect_with_fixtures():
    outcome = _run(
        collect(
            {},
            {
                "fixture_dir": FIXTURES,
                "timeout_seconds": 5.0,
                "sources": [
                    "launchd_plists",
                    "launchctl_list",
                    "cron",
                    "at",
                    "login_items",
                    "shell_startup",
                    "system_extensions",
                    "configuration_profiles",
                    "running_process_match",
                ],
            },
        )
    )
    assert isinstance(outcome, PersistenceOutcome)
    assert outcome.errors == [], outcome.errors
    assert outcome.gaps == [], outcome.gaps

    by_label = {}
    for item in outcome.items:
        by_label.setdefault(item.label, []).append(item)

    # Apple LaunchDaemon: system domain, loaded, signed, notarized, running.
    sysd = by_label["com.apple.sysd"][0]
    assert sysd.domain == "system"
    assert sysd.persistence.loaded is True
    assert sysd.persistence.running is True
    assert sysd.persistence.enabled is True
    assert sysd.code_signing.signed is True
    assert sysd.code_signing.signer == "apple"
    assert sysd.code_signing.notarized is True
    assert sysd.executable.path == "/usr/libexec/sysd"
    assert sysd.executable.exists is True

    # User LaunchAgent from a temp directory: unsigned, not notarized.
    temp = by_label["com.example.temp"][0]
    assert temp.domain == "user"
    assert temp.executable.path == "/tmp/evil.app/Contents/MacOS/evil"
    assert temp.code_signing.signed is False
    assert temp.code_signing.status == "unsigned"
    assert temp.code_signing.notarized is False

    # Disabled service: enabled False.
    disabled = by_label["com.example.disabled"][0]
    assert disabled.persistence.enabled is False

    # Program key fallback (not ProgramArguments).
    program = by_label["com.example.program"][0]
    assert program.executable.path == "/usr/libexec/programd"

    # Missing executable recorded as missing (never crashes).
    missing = by_label["com.apple.missing"][0]
    assert missing.executable.path == "/usr/libexec/missingd"
    assert missing.executable.exists is False

    # Duplicate labels within the same domain flagged on both items.
    dups = by_label["com.example.dup"]
    assert len(dups) == 2
    assert all(d.persistence.duplicate_label for d in dups)

    # launchctl loaded state merged.
    loaded_labels = {i.label for i in outcome.items if i.persistence.loaded}
    assert "com.apple.sysd" in loaded_labels
    assert "com.example.temp" in loaded_labels

    # Cron, at, login items, shell startup, extensions, profiles.
    assert len(outcome.cron) == 1
    cron_paths = {
        cmd["executable_path"]
        for cmd in outcome.cron[0].commands
        if cmd["executable_path"]
    }
    assert cron_paths == {"/usr/libexec/periodic", "/usr/local/bin/backup.sh"}
    assert len(outcome.at_jobs) == 1
    assert outcome.at_jobs[0].executable.path == "/usr/local/bin/at-job.sh"
    assert len(outcome.login_items) == 2
    assert len(outcome.shell_startup) == 1
    assert outcome.shell_startup[0]["references"] == [
        "/Users/alice/.work-env",
        "/usr/local/bin/custom-shell",
    ]
    assert len(outcome.system_extensions) == 2
    assert len(outcome.profiles) == 1
    assert outcome.profiles[0]["ProfileIdentifier"] == "com.example.profile"

    # Running-process match from ps fixture.
    assert any(
        i.persistence.running for i in outcome.items if i.label == "com.apple.sysd"
    )


def test_collect_subset_of_sources():
    outcome = _run(
        collect(
            {},
            {
                "fixture_dir": FIXTURES,
                "timeout_seconds": 5.0,
                "sources": ["launchd_plists"],
            },
        )
    )
    assert len(outcome.items) == 7
    assert outcome.cron == []
    assert outcome.login_items == []


# ------------------------------------------------------------------ missing tool / timeout never crash collection


def test_collect_missing_tool_records_errors(monkeypatch):
    def fake_run(command, *, timeout=30.0, max_output=1_048_576, capture_version=False):
        return SubprocessResult(
            command=list(command),
            exit_code=None,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=f"executable not found: {command[0]}",
            version=None,
        )

    monkeypatch.setattr(collector, "run_command", fake_run)

    # Avoid real filesystem launchd enumeration.
    async def fake_collect_launchd(*, fixture_dir=None, timeout=30.0):
        return (
            [],
            [
                {
                    "resource": "/Library/LaunchDaemons",
                    "reason": "unavailable",
                    "required_permission": "root",
                }
            ],
        )

    monkeypatch.setattr(collector, "_collect_launchd", fake_collect_launchd)
    outcome = _run(collect({}, {"timeout_seconds": 5.0}))
    assert isinstance(outcome, PersistenceOutcome)
    assert outcome.errors, "missing tools must be recorded as errors"
    assert any("launchctl" in e for e in outcome.errors)
    assert any(gap["resource"] == "/Library/LaunchDaemons" for gap in outcome.gaps)


def test_collect_timeout_records_error(monkeypatch):
    def fake_run(command, *, timeout=30.0, max_output=1_048_576, capture_version=False):
        return SubprocessResult(
            command=list(command),
            exit_code=None,
            stdout="",
            stderr="",
            timed_out=True,
            output_truncated=False,
            duration_seconds=timeout,
            error=None,
            version=None,
        )

    monkeypatch.setattr(collector, "run_command", fake_run)

    async def fake_collect_launchd(*, fixture_dir=None, timeout=30.0):
        return ([], [])

    monkeypatch.setattr(collector, "_collect_launchd", fake_collect_launchd)
    outcome = _run(collect({}, {"timeout_seconds": 0.1}))
    assert isinstance(outcome, PersistenceOutcome)
    assert any("launchctl" in e for e in outcome.errors)
