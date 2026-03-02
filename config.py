"""Application configuration and static classification constants."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_ALERTS_RSS_URL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
OTX_SUBSCRIBED_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"

DEFAULT_MAX_ITEMS_PER_SOURCE = 100
DEFAULT_REQUEST_TIMEOUT_SECONDS = 20
DEFAULT_TIMEZONE = "America/Toronto"

FINANCE_KEYWORDS = [
    "bank",
    "financial",
    "payment",
    "swift",
    "atm",
    "fraud",
    "credential",
    "phishing",
    "account takeover",
]

GOVERNMENT_KEYWORDS = [
    "government",
    "federal",
    "state agency",
    "municipal",
    "public sector",
    "critical infrastructure",
    "cisa",
]

RANSOMWARE_KEYWORDS = ["ransomware", "double extortion", "locker"]
CREDENTIAL_KEYWORDS = [
    "credential",
    "account takeover",
    "password",
    "login",
    "identity",
    "mfa fatigue",
]
PHISHING_KEYWORDS = ["phishing", "smishing", "vishing", "business email compromise", "bec"]
VULNERABILITY_KEYWORDS = ["vulnerability", "cve", "exploit", "remote code execution", "rce"]
APT_KEYWORDS = ["apt", "threat actor", "campaign", "malware family", "nation-state", "intrusion set"]

SOURCE_TRUST_ORDER = {
    "OTX": 0,
    "CISA_ALERTS": 1,
    "CISA_KEV": 2,
}

SEVERITY_ORDER = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


@dataclass(slots=True)
class Settings:
    """Runtime configuration loaded from environment and CLI overrides."""

    cisa_kev_url: str
    cisa_alerts_rss_url: str
    otx_subscribed_url: str
    otx_api_key: str | None
    request_timeout_seconds: int



def _load_local_env_file() -> None:
    """Load simple KEY=VALUE pairs from .env without overriding existing env vars."""
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'\"")
        if key:
            os.environ.setdefault(key, value)



def load_settings(otx_api_key_override: str | None = None) -> Settings:
    _load_local_env_file()

    timeout_raw = os.getenv("REQUEST_TIMEOUT_SECONDS", str(DEFAULT_REQUEST_TIMEOUT_SECONDS))
    try:
        timeout = int(timeout_raw)
    except ValueError:
        timeout = DEFAULT_REQUEST_TIMEOUT_SECONDS

    api_key = otx_api_key_override if otx_api_key_override is not None else os.getenv("OTX_API_KEY")

    return Settings(
        cisa_kev_url=CISA_KEV_URL,
        cisa_alerts_rss_url=CISA_ALERTS_RSS_URL,
        otx_subscribed_url=OTX_SUBSCRIBED_URL,
        otx_api_key=api_key,
        request_timeout_seconds=timeout,
    )
