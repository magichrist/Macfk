"""VirusTotal reputation adapter (T-07-05).

Opt-in gate, hash-only default, no file upload, Keychain interface, enrichment
logging. All network is monkeypatched; no live calls.
"""

from __future__ import annotations

import logging

from integrations.virustotal.client import VirusTotalClient
from integrations.virustotal.keychain import macOSKeychain
from integrations.virustotal.reputation import ReputationResult


class FakeKeychain:
    """Test double implementing the Keychain interface."""

    def __init__(self, password: str | None = None):
        self.password = password
        self.writes: list[tuple[str, str, str]] = []

    def get_password(self, service: str, account: str) -> str | None:
        return self.password

    def set_password(self, service: str, account: str, password: str) -> None:
        self.writes.append((service, account, password))

    def delete_password(self, service: str, account: str) -> bool:
        return True


def _client(*, enabled=False, keychain=None, api_key="test-key") -> VirusTotalClient:
    return VirusTotalClient(api_key=api_key, enabled=enabled, keychain=keychain)


# ------------------------------------------------------------------ opt-in gate


def test_client_disabled_by_default_no_lookup():
    client = _client(enabled=False)
    assert client.enabled is False
    assert client.lookup_hash("aa" * 32) is None
    assert client.lookup_ip("1.2.3.4") is None
    assert client.lookup_domain("example.com") is None


def test_disabled_client_never_calls_network():
    client = _client(enabled=False)
    calls = []

    def fake_request(method, path):
        calls.append((method, path))
        return {}

    client._request = fake_request
    assert client.lookup_hash("aa" * 32) is None
    assert calls == []  # opt-in gate: no network call at all


def test_enabled_client_performs_hash_lookup(monkeypatch):
    client = _client(enabled=True)

    calls = []

    def fake_request(method, path):
        calls.append((method, path))
        return {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 3, "total": 70},
                }
            }
        }

    monkeypatch.setattr(client, "_request", fake_request)
    sha256 = "aa" * 32
    result = client.lookup_hash(sha256)

    assert calls == [("GET", f"/files/{sha256}")]  # hash-only file report endpoint
    assert isinstance(result, ReputationResult)
    assert result.indicator_type == "hash"
    assert result.source == "virus_total"
    assert result.malicious is True
    assert result.score == 4  # 3/70 * 100


def test_no_file_upload_path():
    client = _client(enabled=True)
    # No upload method exists: files are never uploaded to VirusTotal.
    assert not hasattr(client, "upload_file")
    assert not hasattr(client, "scan_file")


def test_enabled_ip_and_domain_lookups(monkeypatch):
    client = _client(enabled=True)

    def fake_request(method, path):
        return {
            "data": {
                "attributes": {"last_analysis_stats": {"malicious": 0, "total": 60}}
            }
        }

    monkeypatch.setattr(client, "_request", fake_request)
    ip_result = client.lookup_ip("1.2.3.4")
    domain_result = client.lookup_domain("example.com")

    assert ip_result.malicious is False
    assert ip_result.indicator_type == "ip"
    assert domain_result.indicator_type == "domain"


# ------------------------------------------------------------------ keychain interface


def test_from_keychain_reads_credential_no_secret_in_code():
    keychain = FakeKeychain(password="vt-secret-key")
    client = VirusTotalClient.from_keychain(keychain, enabled=True)
    assert client._api_key == "vt-secret-key"  # resolved from Keychain


def test_from_keychain_missing_credential_degrades_gracefully():
    keychain = FakeKeychain(password=None)
    client = VirusTotalClient.from_keychain(keychain, enabled=True)
    assert client._api_key is None


def test_macOSKeychain_is_best_effort_interface():
    keychain = macOSKeychain()
    assert keychain.get_password("service", "account") is None
    keychain.set_password("service", "account", "pw")  # no-op, never raises
    assert keychain.delete_password("service", "account") is False


# ------------------------------------------------------------------ enrichment logging


def test_enrichment_logged_on_lookup(caplog):
    client = _client(enabled=True)

    def fake_request(method, path):
        return {
            "data": {
                "attributes": {"last_analysis_stats": {"malicious": 1, "total": 50}}
            }
        }

    client._request = fake_request
    with caplog.at_level(logging.INFO, logger="macsoc.integrations.virustotal"):
        client.lookup_hash("aa" * 32)

    records = [r for r in caplog.records if r.name == "macsoc.integrations.virustotal"]
    enrichment = [r for r in records if r.getMessage() == "virustotal_enrichment"]
    assert len(enrichment) == 1
    assert enrichment[0].type == "hash"
    assert enrichment[0].malicious is True
