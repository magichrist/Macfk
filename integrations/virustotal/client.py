"""VirusTotal reputation adapter (First.md §4.3, §13).

Hash-only by default. Opt-in: lookups return ``None`` unless the client has been
explicitly enabled. Files are never uploaded (there is no upload path). Every
enrichment operation is logged. API credentials are read from the Keychain via
the :class:`integrations.virustotal.keychain.Keychain` interface.
"""

from __future__ import annotations

import logging
import urllib.request
from datetime import UTC, datetime

from core.contracts.enums import Confidence

from .keychain import Keychain
from .reputation import ReputationResult

API_BASE = "https://www.virustotal.com/api/v3"


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


class VirusTotalClient:
    """VirusTotal reputation client.

    Parameters
    ----------
    api_key:
        VirusTotal API key. When ``None`` the key is read from the Keychain on
        first use if a :class:`Keychain` is supplied.
    enabled:
        Opt-in gate. Disabled by default; lookups return ``None`` and log the
        skip when disabled.
    keychain:
        Optional Keychain for credential storage (interface only).
    logger:
        Optional logger; defaults to ``macsoc.integrations.virustotal``.
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        enabled: bool = False,
        keychain: Keychain | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._api_key = api_key
        self.enabled = enabled
        self.keychain = keychain
        self._logger = logger or logging.getLogger("macsoc.integrations.virustotal")
        self._resolved_key: str | None = None

    @classmethod
    def from_keychain(
        cls,
        keychain: Keychain,
        *,
        service: str = "macsoc.virustotal",
        account: str = "api_key",
        enabled: bool = False,
    ) -> VirusTotalClient:
        """Build a client whose API key is read from the Keychain (no secret in code)."""
        api_key = keychain.get_password(service, account)
        return cls(api_key=api_key, enabled=enabled, keychain=keychain)

    # ------------------------------------------------------------------ opt-in gate

    def _lookup_gated(
        self, indicator: str, indicator_type: str
    ) -> ReputationResult | None:
        """Shared opt-in gate: disabled lookups are logged and return None."""
        if not self.enabled:
            self._logger.info(
                "virustotal_lookup_skipped",
                extra={
                    "indicator": indicator,
                    "type": indicator_type,
                    "reason": "not opted in",
                },
            )
            return None
        return None  # placeholder; subclasses/callers use the specific methods

    # ------------------------------------------------------------------ lookups (hash-only default)

    def lookup_hash(self, sha256: str) -> ReputationResult | None:
        """Look up a file hash reputation.

        Hash-only: queries the file report endpoint ``/files/{sha256}``. No file
        is ever uploaded.
        """
        if not self.enabled:
            self._logger.info(
                "virustotal_lookup_skipped",
                extra={"indicator": sha256, "type": "hash", "reason": "not opted in"},
            )
            return None
        self._resolve_api_key()
        path = f"/files/{sha256}"
        data = self._request("GET", path)
        result = self._parse_file_report(sha256, data)
        self._log_enrichment("hash", sha256, result)
        return result

    def lookup_ip(self, ip: str) -> ReputationResult | None:
        if not self.enabled:
            self._logger.info(
                "virustotal_lookup_skipped",
                extra={"indicator": ip, "type": "ip", "reason": "not opted in"},
            )
            return None
        self._resolve_api_key()
        path = f"/ip_addresses/{ip}"
        data = self._request("GET", path)
        result = self._parse_generic(ip, "ip", data)
        self._log_enrichment("ip", ip, result)
        return result

    def lookup_domain(self, domain: str) -> ReputationResult | None:
        if not self.enabled:
            self._logger.info(
                "virustotal_lookup_skipped",
                extra={"indicator": domain, "type": "domain", "reason": "not opted in"},
            )
            return None
        self._resolve_api_key()
        path = f"/domains/{domain}"
        data = self._request("GET", path)
        result = self._parse_generic(domain, "domain", data)
        self._log_enrichment("domain", domain, result)
        return result

    # No upload_file / scan_file method: files are never uploaded to VirusTotal.

    # ------------------------------------------------------------------ credentials & network

    def _resolve_api_key(self) -> None:
        if self._resolved_key is not None:
            return
        if self._api_key is not None:
            self._resolved_key = self._api_key
            return
        if self.keychain is not None:
            self._resolved_key = self.keychain.get_password(
                "macsoc.virustotal", "api_key"
            )

    def _request(self, method: str, path: str) -> dict:
        """Perform a VirusTotal API request.

        Separable so tests can monkeypatch it and prove no live network / no
        file upload occurs.
        """
        if self._resolved_key is None:
            raise RuntimeError("no VirusTotal API key configured")
        url = API_BASE + path
        req = urllib.request.Request(
            url,
            method=method,
            headers={
                "x-apikey": self._resolved_key,
                "User-Agent": "MacSOC-VirusTotal/0.1",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as response:
            import json

            return json.loads(response.read().decode("utf-8"))

    # ------------------------------------------------------------------ parsing

    def _parse_file_report(self, sha256: str, data: dict) -> ReputationResult:
        attrs = (
            data.get("data", {}).get("attributes", {}) if isinstance(data, dict) else {}
        )
        stats = attrs.get("last_analysis_stats", {}) if isinstance(attrs, dict) else {}
        malicious = int(stats.get("malicious", 0) or 0)
        total = int(stats.get("total", 0) or 0)
        score = round((malicious / total) * 100) if total else 0
        return ReputationResult(
            indicator=sha256,
            indicator_type="hash",
            source="virus_total",
            score=score,
            malicious=malicious > 0,
            confidence=Confidence.HIGH,
            details={"malicious": malicious, "total": total},
        )

    def _parse_generic(
        self, indicator: str, indicator_type: str, data: dict
    ) -> ReputationResult:
        attrs = (
            data.get("data", {}).get("attributes", {}) if isinstance(data, dict) else {}
        )
        stats = attrs.get("last_analysis_stats", {}) if isinstance(attrs, dict) else {}
        malicious = int(stats.get("malicious", 0) or 0)
        total = int(stats.get("total", 0) or 0)
        score = round((malicious / total) * 100) if total else 0
        return ReputationResult(
            indicator=indicator,
            indicator_type=indicator_type,
            source="virus_total",
            score=score,
            malicious=malicious > 0,
            confidence=Confidence.HIGH,
            details={"malicious": malicious, "total": total},
        )

    # ------------------------------------------------------------------ logging

    def _log_enrichment(
        self, indicator_type: str, indicator: str, result: ReputationResult
    ) -> None:
        self._logger.info(
            "virustotal_enrichment",
            extra={
                "type": indicator_type,
                "indicator": indicator,
                "source": result.source,
                "malicious": result.malicious,
                "score": result.score,
                "confidence": result.confidence.value,
            },
        )
