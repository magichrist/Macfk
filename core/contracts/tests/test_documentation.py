"""Structure tests for agent-00 owned documentation (ARCHITECTURE.md, CONTRIBUTING.md).

Validates the T-00-01 acceptance criteria: every module boundary and shared
service named in First.md §3–§4 has a home in ARCHITECTURE.md, and
CONTRIBUTING.md documents the scoped-test protocol.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

ARCHITECTURE_MODULES = [
    "SystemProfiler",
    "ProcHunter",
    "NetHunter",
    "MalwareHunter",
    "PersistenceHunter",
    "PrivacyHunter",
    "HardeningAudit",
    "FileHunter",
    "LogHunter",
    "AccountHunter",
    "ExtensionHunter",
    "DeviceHunter",
    "VulnHunter",
    "BrowserHunter",
    "DataGuard",
    "ForensicKit",
]

ARCHITECTURE_SERVICES = [
    "Module Manager",
    "Detection Engine",
    "Threat Intelligence",
    "Baseline Engine",
    "Evidence Manager",
    "Reporting Engine",
]


def read(name: str) -> str:
    return (REPO_ROOT / name).read_text(encoding="utf-8")


def test_architecture_covers_every_module_boundary() -> None:
    text = read("docs/ARCHITECTURE.md")
    for module in ARCHITECTURE_MODULES:
        assert module in text, f"module boundary missing from ARCHITECTURE.md: {module}"


def test_architecture_covers_every_shared_service() -> None:
    text = read("docs/ARCHITECTURE.md")
    for service in ARCHITECTURE_SERVICES:
        assert service in text, (
            f"shared service missing from ARCHITECTURE.md: {service}"
        )


def test_architecture_documents_module_contract_and_permissions() -> None:
    text = read("docs/ARCHITECTURE.md")
    assert "SecurityModule" in text
    assert "ModuleResult" in text
    assert "SUCCESS" in text and "PARTIAL" in text
    assert "Level 0" in text and "Level 3" in text


def test_contributing_documents_scoped_tests() -> None:
    text = read("CONTRIBUTING.md")
    assert "scripts/test.sh" in text
    assert "pytest" in text
    assert "DONE protocol" in text


def test_adrs_have_required_sections() -> None:
    adrs = [
        "docs/adr/ADR-0001-hybrid-python-swift.md",
        "docs/adr/ADR-0002-declarative-yaml-rules.md",
        "docs/adr/ADR-0003-read-only-local-first-privacy.md",
        "docs/adr/ADR-0004-snapshot-before-native-telemetry.md",
    ]
    sections = ["Context", "Decision", "Alternatives", "Consequences"]
    for rel in adrs:
        text = read(rel)
        for section in sections:
            assert f"## {section}" in text, f"{rel} missing ## {section}"


def test_threat_model_covers_all_twelve_threats() -> None:
    text = read("docs/architecture/threat-model.md")
    threats = [
        "Malicious local files",
        "Malformed plist data",
        "Malformed Mach-O files",
        "Malicious YARA inputs",
        "Corrupted database files",
        "Malicious module manifests",
        "Untrusted third-party integrations",
        "Command injection",
        "Symlink attacks",
        "Race conditions",
        "Evidence tampering",
        "Privileged helper compromise",
    ]
    for threat in threats:
        assert threat in text, f"threat missing from threat model: {threat}"
    assert "Mitigation owner" in text
    assert "Linked test area" in text


def test_native_feasibility_states_separate_track() -> None:
    text = read("docs/architecture/native-feasibility.md")
    topics = [
        "Endpoint Security",
        "Network Extension",
        "OSLogStore",
        "FSEvents",
        "code signing",
        "separate track",
        "must not block",
    ]
    for topic in topics:
        assert topic.lower() in text.lower(), (
            f"topic missing from native feasibility: {topic}"
        )
